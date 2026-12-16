// Command pipewarden audits GitHub Actions workflows for security weaknesses.
package main

import (
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ErenYeager1836/pipewarden/internal/audit"
)

var version = "0.1.0"

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	audit.Version = version
	fset := flag.NewFlagSet("pipewarden", flag.ContinueOnError)
	fset.SetOutput(stderr)
	var (
		format, output, minSev, failOn string
		disable                        stringList
		listRules, noColor, showVer    bool
	)
	fset.StringVar(&format, "format", "text", "output format: text, json, sarif")
	fset.StringVar(&output, "o", "", "write output to a file")
	fset.StringVar(&minSev, "min-severity", "info", "hide findings below: info, low, medium, high, critical")
	fset.StringVar(&failOn, "fail-on", "high", "exit 1 if a finding is at or above this severity (none disables)")
	fset.Var(&disable, "disable", "rule ID to skip (repeatable)")
	fset.BoolVar(&listRules, "list-rules", false, "print the rule catalog and exit")
	fset.BoolVar(&noColor, "no-color", false, "disable colors")
	fset.BoolVar(&showVer, "version", false, "print version")
	fset.Usage = func() {
		fmt.Fprintln(stderr, "Usage: pipewarden [flags] [path...]\n\nPaths may be a repository root, a .github/workflows directory or a workflow file (default: .).\n\nFlags:")
		fset.PrintDefaults()
	}
	// Go's flag package stops at the first non-flag argument; keep parsing so that flags may
	// come before or after the paths ("pipewarden repo --fail-on none").
	var paths []string
	for rest := args; ; {
		if err := fset.Parse(rest); err != nil {
			return 2
		}
		rest = fset.Args()
		if len(rest) == 0 {
			break
		}
		paths = append(paths, rest[0])
		rest = rest[1:]
	}
	if showVer {
		fmt.Fprintln(stdout, "pipewarden", version)
		return 0
	}
	if listRules {
		for _, r := range audit.Rules {
			fmt.Fprintf(stdout, "%-24s %-9s CWE-%-4d %s\n", r.ID, r.Severity, r.CWE, r.Title)
		}
		return 0
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}

	files, errs := discover(paths)
	opts := audit.Options{Disable: map[string]bool{}}
	for _, d := range disable {
		opts.Disable[d] = true
	}
	var findings []audit.Finding
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		wf, err := audit.Parse(f, data)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		findings = append(findings, audit.Audit(wf, opts)...)
	}
	min := audit.ParseSeverity(minSev)
	kept := findings[:0]
	for _, f := range findings {
		if f.Severity >= min {
			kept = append(kept, f)
		}
	}
	findings = kept

	out := stdout
	if output != "" {
		f, err := os.Create(output)
		if err != nil {
			fmt.Fprintln(stderr, "pipewarden:", err)
			return 2
		}
		defer f.Close()
		out = f
	}
	switch format {
	case "json":
		_ = audit.JSON(out, findings, len(files), errs)
	case "sarif":
		_ = audit.SARIF(out, findings)
	default:
		color := !noColor && output == "" && isTerminal(stdout) && os.Getenv("NO_COLOR") == ""
		audit.Text(out, findings, len(files), color)
	}
	for _, e := range errs {
		fmt.Fprintln(stderr, "error:", e)
	}

	if len(files) == 0 {
		fmt.Fprintln(stderr, "pipewarden: no workflow files found")
		return 2
	}
	if failOn != "none" {
		threshold := audit.ParseSeverity(failOn)
		for _, f := range findings {
			if f.Severity >= threshold {
				return 1
			}
		}
	}
	if len(errs) > 0 {
		return 2 // a file that cannot be parsed must not pass silently
	}
	return 0
}

// discover expands paths to workflow files. A directory is searched for
// .github/workflows/*.y(a)ml, plus action.y(a)ml composite actions.
func discover(paths []string) (files, errs []string) {
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if !info.IsDir() {
			add(p)
			continue
		}
		_ = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case "node_modules", ".git", "vendor":
					return filepath.SkipDir
				}
				return nil
			}
			slash := filepath.ToSlash(path)
			isYAML := strings.HasSuffix(slash, ".yml") || strings.HasSuffix(slash, ".yaml")
			inWorkflows := strings.Contains(slash, ".github/workflows/") || strings.HasPrefix(slash, ".github/workflows/")
			base := filepath.Base(slash)
			isAction := base == "action.yml" || base == "action.yaml"
			if isYAML && (inWorkflows || isAction || filepath.Base(filepath.Dir(path)) == "workflows" && info.IsDir()) {
				add(path)
			}
			return nil
		})
	}
	sort.Strings(files)
	return files, errs
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
