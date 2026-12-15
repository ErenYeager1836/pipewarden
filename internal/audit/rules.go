package audit

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Severity of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	return [...]string{"info", "low", "medium", "high", "critical"}[s]
}

// MarshalText renders severities as names in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity converts a name to a Severity (unknown names give Info).
func ParseSeverity(s string) Severity {
	for i, n := range []string{"info", "low", "medium", "high", "critical"} {
		if strings.EqualFold(s, n) {
			return Severity(i)
		}
	}
	return Info
}

// Finding is one weakness in one workflow.
type Finding struct {
	Rule        string   `json:"rule"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Job         string   `json:"job,omitempty"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
	CWE         int      `json:"cwe,omitempty"`
}

// RuleInfo describes a rule for --list-rules and SARIF.
type RuleInfo struct {
	ID, Title string
	Severity  Severity
	CWE       int
}

// Rules is the catalog.
var Rules = []RuleInfo{
	{"script-injection", "Untrusted input interpolated into a script", High, 94},
	{"pwn-request", "Privileged trigger checks out untrusted code", Critical, 829},
	{"env-injection", "Untrusted input written to GITHUB_ENV or GITHUB_PATH", Critical, 94},
	{"unpinned-action", "Action not pinned to a commit SHA", Medium, 829},
	{"excessive-permissions", "Workflow token has broader access than needed", Medium, 250},
	{"hardcoded-credential", "Credential committed in a workflow", Critical, 798},
	{"unsecure-commands", "Deprecated unsafe workflow commands enabled", High, 94},
	{"self-hosted-untrusted", "Self-hosted runner reachable from untrusted code", Medium, 668},
	{"secrets-inherit", "All secrets passed to a called workflow", Low, 250},
	{"remote-script-pipe", "Remote script piped into a shell", Medium, 494},
}

var ruleByID = func() map[string]RuleInfo {
	m := map[string]RuleInfo{}
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// Options tune the audit.
type Options struct {
	// Disable lists rule IDs to skip.
	Disable map[string]bool
}

// privileged triggers run with a write token and secrets even for events that outsiders can cause.
var privilegedTriggers = []string{"pull_request_target", "workflow_run", "issue_comment", "issues",
	"discussion", "discussion_comment", "pull_request_review", "pull_request_review_comment"}

func (w *Workflow) privileged() []string {
	var out []string
	for _, t := range privilegedTriggers {
		if w.Triggers[t] {
			out = append(out, t)
		}
	}
	return out
}

// Audit runs every rule over a workflow.
func Audit(w *Workflow, opts Options) []Finding {
	a := &auditor{w: w, opts: opts}
	a.permissions()
	for _, j := range w.Jobs {
		a.job(j)
		for _, s := range j.Steps {
			a.step(j, s)
		}
	}
	a.envBlocks()
	sort.SliceStable(a.out, func(i, k int) bool {
		if a.out[i].Severity != a.out[k].Severity {
			return a.out[i].Severity > a.out[k].Severity
		}
		return a.out[i].Line < a.out[k].Line
	})
	return a.out
}

type auditor struct {
	w    *Workflow
	opts Options
	out  []Finding
	seen map[string]bool
}

func (a *auditor) add(rule string, sev Severity, job string, line int, msg, fix string) {
	if a.opts.Disable[rule] {
		return
	}
	key := fmt.Sprintf("%s|%d|%s", rule, line, msg)
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	info := ruleByID[rule]
	a.out = append(a.out, Finding{Rule: rule, Title: info.Title, Severity: sev, File: a.w.Path,
		Line: line, Job: job, Message: msg, Remediation: fix, CWE: info.CWE})
}

// ---------------------------------------------------------------------------
// permissions
// ---------------------------------------------------------------------------

func (a *auditor) permissions() {
	w := a.w
	if w.Permissions != nil && w.Permissions.WriteAll {
		a.add("excessive-permissions", High, "", w.Permissions.Line,
			"permissions: write-all grants every scope to the workflow token",
			"List only the scopes the workflow needs, for example `permissions: { contents: read }`.")
	}
	if w.Permissions == nil && len(w.Jobs) > 0 && !isComposite(w) {
		missing := 0
		for _, j := range w.Jobs {
			if j.Permissions == nil && j.Uses == "" {
				missing++
			}
		}
		if missing > 0 {
			sev := Medium
			if len(w.privileged()) > 0 {
				sev = High
			}
			a.add("excessive-permissions", sev, "", 1,
				"no `permissions:` block: the token gets the repository's default scopes, which are read/write unless the org restricts them",
				"Add a top-level `permissions: { contents: read }` and grant extra scopes per job.")
		}
	}
}

func isComposite(w *Workflow) bool {
	return len(w.Jobs) == 1 && w.Jobs[0].ID == "(composite action)"
}

// ---------------------------------------------------------------------------
// jobs
// ---------------------------------------------------------------------------

func (a *auditor) job(j *Job) {
	if j.Permissions != nil && j.Permissions.WriteAll {
		a.add("excessive-permissions", High, j.ID, j.Permissions.Line,
			"permissions: write-all grants every scope to this job",
			"List only the scopes this job needs.")
	}
	if j.InheritSecrets {
		sev := Low
		if strings.HasPrefix(j.Uses, "./") {
			sev = Info // same-repository workflow: code the repo already controls
		}
		a.add("secrets-inherit", sev, j.ID, j.SecretsLine,
			"`secrets: inherit` hands every repository secret to "+j.Uses,
			"Pass only the secrets the called workflow needs, by name.")
	}
	for _, label := range j.RunsOn {
		if !strings.EqualFold(label, "self-hosted") {
			continue
		}
		for _, t := range []string{"pull_request", "pull_request_target", "issue_comment", "workflow_run"} {
			if a.w.Triggers[t] {
				a.add("self-hosted-untrusted", Medium, j.ID, j.Line,
					fmt.Sprintf("job runs on a self-hosted runner and the workflow triggers on %s; code from a fork can run on your infrastructure and persist between jobs", t),
					"Use GitHub-hosted runners for untrusted triggers, or require approval for fork workflows and use ephemeral runners.")
				break
			}
		}
	}
	a.kvChecks(j.ID, j.Env)
}

func (a *auditor) envBlocks() {
	a.kvChecks("", a.w.Env)
}

// ---------------------------------------------------------------------------
// steps
// ---------------------------------------------------------------------------

var (
	expr   = regexp.MustCompile(`\$\{\{(.*?)\}\}`)
	sha40  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256 = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	pipe   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\biex\s*\(\s*(?:new-object|iwr|irm|invoke-webrequest)`)
	toEnv  = regexp.MustCompile(`>>\s*"?\$\{?(?:GITHUB_ENV|GITHUB_PATH)\}?"?|\bGITHUB_ENV\b[^\n]*<<|\$GITHUB_(?:ENV|PATH)`)
)

// Contexts an outsider controls. Matching is on the text of one ${{ }} expression.
var untrusted = []*regexp.Regexp{
	regexp.MustCompile(`(?i)github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)\b`),
	regexp.MustCompile(`(?i)github\.event\.(?:comment|review|review_comment)\.body\b`),
	regexp.MustCompile(`(?i)github\.event\.pull_request\.head\.(?:ref|label)\b`),
	regexp.MustCompile(`(?i)github\.event\.pull_request\.head\.repo\.(?:default_branch|description|homepage)\b`),
	regexp.MustCompile(`(?i)github\.head_ref\b`),
	regexp.MustCompile(`(?i)github\.event\.head_commit\.(?:message|author\.(?:name|email))\b`),
	regexp.MustCompile(`(?i)github\.event\.commits\b[^|&]*\.(?:message|author\.(?:name|email))\b`),
	regexp.MustCompile(`(?i)github\.event\.pages\b[^|&]*\.page_name\b`),
	regexp.MustCompile(`(?i)github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:name|email))|pull_requests\b[^|&]*\.head\.ref)\b`),
	regexp.MustCompile(`(?i)github\.event\.client_payload\b`),
}

// Contexts controlled by someone with write access: weaker, but still injection into a shell.
var semiTrusted = regexp.MustCompile(`(?i)\b(?:github\.event\.inputs\.\w+|inputs\.\w+)`)

func untrustedExpr(e string) (name string, ok bool) {
	for _, re := range untrusted {
		if m := re.FindString(e); m != "" {
			return m, true
		}
	}
	return "", false
}

func (a *auditor) step(j *Job, s *Step) {
	if s.Uses != "" {
		a.uses(j, s)
	}
	if s.Run != "" {
		a.script(j, s, s.Run, s.RunLine, true)
	}
	if strings.HasPrefix(s.Uses, "actions/github-script@") {
		if script, ok := s.WithValue("script"); ok {
			line := s.UsesLine
			for _, kv := range s.With {
				if kv.Key == "script" {
					line = kv.Line
				}
			}
			a.script(j, s, script, line, false)
		}
	}
	a.kvChecks(j.ID, s.Env)
	a.kvChecks(j.ID, s.With)
}

func (a *auditor) script(j *Job, s *Step, script string, base int, isShell bool) {
	for _, m := range expr.FindAllStringSubmatchIndex(script, -1) {
		e := script[m[2]:m[3]]
		line := LineInScript(base, script, m[0])
		if name, bad := untrustedExpr(e); bad {
			sev := High
			if len(a.w.privileged()) > 0 {
				sev = Critical
			}
			a.add("script-injection", sev, j.ID, line,
				fmt.Sprintf("`${{ %s }}` is expanded into the script before it runs, so its value can inject commands. %s",
					strings.TrimSpace(e), triggerNote(a.w)),
				fmt.Sprintf("Pass it through an environment variable and quote it: `env: { VALUE: ${{ %s }} }` then use \"$VALUE\" in the script.", name))
			if isShell && toEnv.MatchString(script) {
				a.add("env-injection", Critical, j.ID, line,
					"untrusted input reaches a script that writes to $GITHUB_ENV or $GITHUB_PATH; an attacker can set LD_PRELOAD, NODE_OPTIONS or PATH for every later step",
					"Never derive environment variables from event data. If you must, validate against a strict allow-list first.")
			}
		} else if semiTrusted.MatchString(e) && isShell {
			a.add("script-injection", Low, j.ID, line,
				fmt.Sprintf("`${{ %s }}` is an input expanded straight into a script; callers with write access can inject commands", strings.TrimSpace(e)),
				"Pass inputs through `env:` and quote them in the script.")
		}
	}
	if isShell && pipe.MatchString(script) {
		a.add("remote-script-pipe", Medium, j.ID, LineInScript(base, script, pipe.FindStringIndex(script)[0]),
			"a remote script is piped straight into a shell, so a compromised host or a hijacked URL runs code in this job",
			"Download to a file, verify a pinned checksum or signature, then run it.")
	}
}

func triggerNote(w *Workflow) string {
	if p := w.privileged(); len(p) > 0 {
		return "This workflow runs on " + strings.Join(p, ", ") + ", which executes with a write token and secrets."
	}
	return ""
}

func (a *auditor) uses(j *Job, s *Step) {
	if strings.HasPrefix(s.Uses, "docker://") {
		if !sha256.MatchString(s.Uses) {
			a.add("unpinned-action", Low, j.ID, s.UsesLine,
				fmt.Sprintf("docker image %s is referenced by tag, which can be moved", s.Uses),
				"Pin the image by digest: `docker://image@sha256:...`.")
		}
		return
	}
	name, ref, ok := splitUses(s.Uses)
	if !ok {
		return
	}
	a.unpinned(j, s, name, ref)
	a.pwnRequest(j, s, name)
}

func (a *auditor) unpinned(j *Job, s *Step, name, ref string) {
	if sha40.MatchString(ref) {
		return
	}
	owner, _, _ := strings.Cut(name, "/")
	firstParty := strings.EqualFold(owner, "actions") || strings.EqualFold(owner, "github")
	sev := Medium
	why := "a tag can be moved to different code at any time (as happened with tj-actions/changed-files in 2025)"
	switch {
	case ref == "":
		sev, why = High, "no ref at all: it tracks the default branch"
	case ref == "main" || ref == "master" || ref == "latest" || ref == "dev" || ref == "develop" || ref == "HEAD":
		sev, why = High, "a branch reference runs whatever was last pushed"
	case firstParty:
		sev = Low
	}
	a.add("unpinned-action", sev, j.ID, s.UsesLine,
		fmt.Sprintf("%s@%s is not pinned to a commit SHA: %s", name, ref, why),
		fmt.Sprintf("Pin to the full commit SHA and keep the tag as a comment: `uses: %s@<40-char-sha> # %s`.", name, ref))
}

// refs that point at the code a pull request brings
var untrustedRef = regexp.MustCompile(`(?i)github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch|repository)|refs/pull/|github\.event\.number|github\.event\.issue\.number|github\.event\.pull_request\.number`)

func (a *auditor) pwnRequest(j *Job, s *Step, name string) {
	if !strings.EqualFold(name, "actions/checkout") {
		return
	}
	priv := a.w.privileged()
	if len(priv) == 0 {
		return
	}
	for _, key := range []string{"ref", "repository"} {
		v, ok := s.WithValue(key)
		if !ok || !untrustedRef.MatchString(v) && !strings.Contains(v, "github.event.pull_request.head.repo") &&
			!strings.Contains(v, "github.event.workflow_run.head_repository") {
			continue
		}
		var line int
		for _, kv := range s.With {
			if kv.Key == key {
				line = kv.Line
			}
		}
		a.add("pwn-request", Critical, j.ID, line,
			fmt.Sprintf("workflow runs on %s (write token and secrets) and checks out %s=%q, which is code from an untrusted pull request. Any build step, test or script then runs the attacker's code with those privileges",
				strings.Join(priv, ", "), key, v),
			"Split it in two: run untrusted code in an unprivileged `pull_request` workflow, and hand results to a privileged `workflow_run` workflow that never executes them. Never check out the PR head in a privileged job.")
		return
	}
}

// ---------------------------------------------------------------------------
// env / with values
// ---------------------------------------------------------------------------

var credentials = []struct {
	name string
	re   *regexp.Regexp
}{
	{"GitHub personal access token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b`)},
	{"AWS access key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`)},
	{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY`)},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"Stripe live key", regexp.MustCompile(`\b[sr]k_live_[A-Za-z0-9]{20,}\b`)},
}

func (a *auditor) kvChecks(job string, list []KV) {
	for _, kv := range list {
		if strings.Contains(kv.Value, "${{") {
			continue // a reference, not a literal
		}
		for _, c := range credentials {
			if c.re.MatchString(kv.Value) {
				a.add("hardcoded-credential", Critical, job, kv.Line,
					fmt.Sprintf("`%s` contains what looks like a %s", kv.Key, c.name),
					"Revoke it now, then store it as an encrypted secret and reference `${{ secrets.NAME }}`.")
			}
		}
		if kv.Key == "ACTIONS_ALLOW_UNSECURE_COMMANDS" && strings.EqualFold(kv.Value, "true") {
			a.add("unsecure-commands", High, job, kv.Line,
				"ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables set-env and add-path, which let any logged output modify the environment",
				"Remove it and use the $GITHUB_ENV and $GITHUB_PATH files.")
		}
	}
}
