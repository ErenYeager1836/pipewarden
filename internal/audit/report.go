package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Version is set by the main package.
var Version = "dev"

const (
	reset = "\033[0m"
	bold  = "\033[1m"
	dim   = "\033[2m"
)

var sevColor = map[Severity]string{
	Critical: "\033[1;31m", High: "\033[31m", Medium: "\033[33m", Low: "\033[36m", Info: "\033[2m",
}

// Text writes a human-readable report.
func Text(w io.Writer, findings []Finding, files int, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + reset
	}
	for _, f := range findings {
		loc := fmt.Sprintf("%s:%d", f.File, f.Line)
		if f.Job != "" {
			loc += " (job " + f.Job + ")"
		}
		fmt.Fprintf(w, "%s %s  %s\n", c(sevColor[f.Severity], strings.ToUpper(f.Severity.String())), c(bold, f.Title), c(dim, "["+f.Rule+"]"))
		fmt.Fprintf(w, "  %s\n  %s\n  %s\n\n", loc, f.Message, c(dim, "fix: "+f.Remediation))
	}
	counts := map[Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	if len(findings) == 0 {
		fmt.Fprintf(w, "No findings in %d workflow file(s).\n", files)
		return
	}
	var parts []string
	for s := Critical; s >= Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	fmt.Fprintf(w, "%d finding(s) in %d workflow file(s): %s\n", len(findings), files, strings.Join(parts, ", "))
}

// JSON writes machine-readable output.
func JSON(w io.Writer, findings []Finding, files int, errs []string) error {
	if findings == nil {
		findings = []Finding{}
	}
	if errs == nil {
		errs = []string{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"tool": "pipewarden", "version": Version, "files_scanned": files, "findings": findings, "errors": errs,
	})
}

var sarifLevel = map[Severity]string{Critical: "error", High: "error", Medium: "warning", Low: "note", Info: "note"}
var securitySeverity = map[Severity]string{Critical: "9.5", High: "8.0", Medium: "5.5", Low: "3.0", Info: "1.0"}

// SARIF writes SARIF 2.1.0 for GitHub code scanning.
func SARIF(w io.Writer, findings []Finding) error {
	rules := make([]map[string]any, 0, len(Rules))
	for _, r := range Rules {
		rules = append(rules, map[string]any{
			"id":                   r.ID,
			"shortDescription":     map[string]string{"text": r.Title},
			"defaultConfiguration": map[string]string{"level": sarifLevel[r.Severity]},
			"properties": map[string]any{
				"tags":              []string{"security", "ci-cd", fmt.Sprintf("external/cwe/cwe-%d", r.CWE)},
				"security-severity": securitySeverity[r.Severity],
			},
		})
	}
	results := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		results = append(results, map[string]any{
			"ruleId":  f.Rule,
			"level":   sarifLevel[f.Severity],
			"message": map[string]string{"text": f.Message + " Fix: " + f.Remediation},
			"locations": []map[string]any{{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": strings.TrimPrefix(f.File, "./")},
				"region":           map[string]int{"startLine": max(f.Line, 1)},
			}}},
			"partialFingerprints": map[string]string{
				"pipewarden/v1": fmt.Sprintf("%s|%s|%s|%s", f.Rule, f.File, f.Job, f.Message),
			},
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{"driver": map[string]any{
				"name": "pipewarden", "version": Version,
				"informationUri": "https://github.com/ErenYeager1836/pipewarden", "rules": rules,
			}},
			"results": results,
		}},
	})
}
