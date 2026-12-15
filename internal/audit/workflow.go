// Package audit finds security weaknesses in GitHub Actions workflows.
package audit

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Workflow is a parsed workflow (or composite action) with source positions.
type Workflow struct {
	Path        string
	Triggers    map[string]bool
	Permissions *Permissions // workflow level; nil when absent
	Jobs        []*Job
	Env         []KV
	root        *yaml.Node
}

// Permissions of a workflow or job.
type Permissions struct {
	Line     int
	WriteAll bool
	Scopes   map[string]string // scope -> read|write|none
}

// HasWrite reports whether any scope grants write access.
func (p *Permissions) HasWrite() bool {
	if p == nil {
		return false
	}
	if p.WriteAll {
		return true
	}
	for _, v := range p.Scopes {
		if v == "write" {
			return true
		}
	}
	return false
}

// KV is a key/value pair with the line of its value.
type KV struct {
	Key, Value string
	Line       int
}

// Job is one job of a workflow.
type Job struct {
	ID             string
	Line           int
	RunsOn         []string
	Permissions    *Permissions
	Uses           string // reusable workflow call
	UsesLine       int
	InheritSecrets bool
	SecretsLine    int
	Env            []KV
	Steps          []*Step
}

// Step is one step of a job.
type Step struct {
	Name     string
	Line     int
	Uses     string
	UsesLine int
	Run      string
	RunLine  int // line of the first line of the script
	With     []KV
	Env      []KV
}

// With returns the value of a "with:" input.
func (s *Step) WithValue(key string) (string, bool) {
	for _, kv := range s.With {
		if strings.EqualFold(kv.Key, key) {
			return kv.Value, true
		}
	}
	return "", false
}

// ActionName returns "owner/repo" for a "uses:" reference ("" for local or docker steps).
func (s *Step) ActionName() string {
	name, _, ok := splitUses(s.Uses)
	if !ok {
		return ""
	}
	return name
}

// splitUses parses "owner/repo[/path]@ref". ok is false for local paths and docker images.
func splitUses(uses string) (name, ref string, ok bool) {
	if uses == "" || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") {
		return "", "", false
	}
	name, ref, found := strings.Cut(uses, "@")
	if !found {
		return name, "", true
	}
	return name, ref, true
}

// Parse parses a workflow or composite action. Syntax errors are returned.
func Parse(path string, data []byte) (*Workflow, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("%s: empty file", path)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a workflow (top level is not a mapping)", path)
	}
	root := doc.Content[0]
	w := &Workflow{Path: path, Triggers: map[string]bool{}, root: root}

	// "on" parses as a plain string key in YAML 1.2 but some tools emit it as bool true.
	if n := get(root, "on"); n != nil {
		w.Triggers = triggers(n)
	} else if n := getKeyTrue(root); n != nil {
		w.Triggers = triggers(n)
	}
	w.Permissions = permissions(get(root, "permissions"))
	w.Env = kvs(get(root, "env"))

	if jobs := get(root, "jobs"); jobs != nil && jobs.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(jobs.Content); i += 2 {
			w.Jobs = append(w.Jobs, parseJob(jobs.Content[i], jobs.Content[i+1]))
		}
	}
	// composite actions: runs.steps
	if runs := get(root, "runs"); runs != nil {
		if steps := get(runs, "steps"); steps != nil {
			w.Jobs = append(w.Jobs, &Job{ID: "(composite action)", Line: runs.Line, Steps: parseSteps(steps)})
		}
	}
	return w, nil
}

func parseJob(key, n *yaml.Node) *Job {
	j := &Job{ID: key.Value, Line: key.Line}
	if n.Kind != yaml.MappingNode {
		return j
	}
	j.RunsOn = runsOn(get(n, "runs-on"))
	j.Permissions = permissions(get(n, "permissions"))
	j.Env = kvs(get(n, "env"))
	if u := get(n, "uses"); u != nil {
		j.Uses, j.UsesLine = u.Value, u.Line
	}
	if s := get(n, "secrets"); s != nil && s.Kind == yaml.ScalarNode && s.Value == "inherit" {
		j.InheritSecrets, j.SecretsLine = true, s.Line
	}
	j.Steps = parseSteps(get(n, "steps"))
	return j
}

func parseSteps(n *yaml.Node) []*Step {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []*Step
	for _, sn := range n.Content {
		if sn.Kind != yaml.MappingNode {
			continue
		}
		s := &Step{Line: sn.Line}
		if v := get(sn, "name"); v != nil {
			s.Name = v.Value
		}
		if v := get(sn, "uses"); v != nil {
			s.Uses, s.UsesLine = strings.TrimSpace(v.Value), v.Line
		}
		if v := get(sn, "run"); v != nil {
			s.Run, s.RunLine = v.Value, scriptLine(v)
		}
		s.With = kvs(get(sn, "with"))
		s.Env = kvs(get(sn, "env"))
		out = append(out, s)
	}
	return out
}

// scriptLine returns the line of the first script line: block scalars (| or >) start on the next line.
func scriptLine(v *yaml.Node) int {
	if v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return v.Line + 1
	}
	return v.Line
}

// LineInScript maps an offset in a multi-line script back to a source line.
func LineInScript(base int, script string, offset int) int {
	return base + strings.Count(script[:min(offset, len(script))], "\n")
}

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// getKeyTrue finds a key that YAML 1.1 parsers read as the boolean true (the unquoted word "on").
func getKeyTrue(m *yaml.Node) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Tag == "!!bool" && m.Content[i].Value == "true" {
			return m.Content[i+1]
		}
	}
	return nil
}

func triggers(n *yaml.Node) map[string]bool {
	out := map[string]bool{}
	switch n.Kind {
	case yaml.ScalarNode:
		out[n.Value] = true
	case yaml.SequenceNode:
		for _, c := range n.Content {
			out[c.Value] = true
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			out[n.Content[i].Value] = true
		}
	}
	return out
}

func permissions(n *yaml.Node) *Permissions {
	if n == nil {
		return nil
	}
	p := &Permissions{Line: n.Line, Scopes: map[string]string{}}
	switch n.Kind {
	case yaml.ScalarNode:
		p.WriteAll = n.Value == "write-all"
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			p.Scopes[n.Content[i].Value] = n.Content[i+1].Value
		}
	}
	return p
}

func runsOn(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
		return out
	case yaml.MappingNode: // runs-on: { group: ..., labels: ... }
		var out []string
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, runsOn(n.Content[i+1])...)
		}
		return out
	}
	return nil
}

func kvs(n *yaml.Node) []KV {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]KV, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		v := n.Content[i+1]
		out = append(out, KV{Key: n.Content[i].Value, Value: v.Value, Line: v.Line})
	}
	return out
}

// TriggerList returns trigger names, sorted.
func (w *Workflow) TriggerList() []string {
	var out []string
	for t := range w.Triggers {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
