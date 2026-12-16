package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

var vulnerable = filepath.Join("..", "..", "testdata", "vulnerable")
var safe = filepath.Join("..", "..", "testdata", "safe")

// Flags must work before AND after the paths. Go's flag package alone stops at the first path,
// which silently turned every later flag into a bogus file path.
func TestFlagsMayFollowPaths(t *testing.T) {
	for name, args := range map[string][]string{
		"flags first": {"-format", "json", "-fail-on", "none", vulnerable},
		"flags last":  {vulnerable, "-format", "json", "-fail-on", "none"},
		"mixed":       {"-format", "json", vulnerable, "-fail-on", "none"},
	} {
		code, out, errb := runCLI(t, args...)
		if code != 0 {
			t.Errorf("%s: exit %d, stderr %q", name, code, errb)
			continue
		}
		var doc struct {
			Findings []struct{ Rule string } `json:"findings"`
			Errors   []string                `json:"errors"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Errorf("%s: output is not JSON (flags were ignored?): %v\n%.200s", name, err, out)
			continue
		}
		if len(doc.Findings) < 10 || len(doc.Errors) != 0 {
			t.Errorf("%s: %d findings, errors %v", name, len(doc.Findings), doc.Errors)
		}
	}
}

func TestDisableAfterPathAppliesAndFailOnGates(t *testing.T) {
	code, out, _ := runCLI(t, vulnerable, "-format", "json", "-disable", "pwn-request", "-fail-on", "none")
	if code != 0 || bytes.Contains([]byte(out), []byte(`"rule": "pwn-request"`)) {
		t.Errorf("disable after the path was ignored (exit %d)", code)
	}
	if code, _, _ := runCLI(t, vulnerable, "-fail-on", "high"); code != 1 {
		t.Errorf("a high finding must exit 1, got %d", code)
	}
	if code, _, _ := runCLI(t, safe); code != 0 {
		t.Errorf("the safe fixture must exit 0, got %d", code)
	}
}

func TestMultiplePathsAndErrors(t *testing.T) {
	if code, _, _ := runCLI(t, safe, "-min-severity", "high", vulnerable, "-fail-on", "none"); code != 0 {
		t.Errorf("two paths with trailing flags: exit %d", code)
	}
	if code, _, _ := runCLI(t, "/does/not/exist"); code != 2 {
		t.Errorf("missing path must exit 2, got %d", code)
	}
	if code, _, _ := runCLI(t, "-list-rules"); code != 0 {
		t.Errorf("-list-rules exit %d", code)
	}
}
