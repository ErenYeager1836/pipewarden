package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, yaml string) []Finding {
	t.Helper()
	w, err := Parse("wf.yml", []byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return Audit(w, Options{})
}

func rules(fs []Finding) map[string]Severity {
	m := map[string]Severity{}
	for _, f := range fs {
		if f.Severity > m[f.Rule] {
			m[f.Rule] = f.Severity
		}
	}
	return m
}

func wf(on, steps string) string {
	return "name: t\non: " + on + "\npermissions: { contents: read }\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n" + steps
}

func TestScriptInjection(t *testing.T) {
	cases := []struct {
		name, on, step string
		want           Severity // 0 = must not report script-injection
	}{
		{"pr title, plain trigger", "pull_request", "      - run: echo ${{ github.event.pull_request.title }}\n", High},
		{"issue body, privileged trigger", "issues", "      - run: echo ${{ github.event.issue.body }}\n", Critical},
		{"head_ref", "pull_request", "      - run: git checkout ${{ github.head_ref }}\n", High},
		{"commit message", "push", "      - run: echo '${{ github.event.head_commit.message }}'\n", High},
		{"nested commits expr", "push", "      - run: echo ${{ github.event.commits[0].author.email }}\n", High},
		{"workflow_run branch", "workflow_run", "      - run: echo ${{ github.event.workflow_run.head_branch }}\n", Critical},
		{"safe via env", "pull_request", "      - env:\n          T: ${{ github.event.pull_request.title }}\n        run: echo \"$T\"\n", 0},
		{"trusted context", "pull_request", "      - run: echo ${{ github.sha }} ${{ github.run_id }} ${{ github.actor }}\n", 0},
		{"secret reference", "push", "      - run: echo ${{ secrets.TOKEN }}\n", 0},
		{"github-script", "issue_comment", "      - uses: actions/github-script@v7\n        with:\n          script: |\n            core.info('${{ github.event.comment.body }}')\n", Critical},
		{"workflow input is weak", "workflow_dispatch", "      - run: echo ${{ inputs.name }}\n", Low},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules(run(t, wf(c.on, c.step)))["script-injection"]
			if got != c.want {
				t.Errorf("severity = %s, want %s", got, c.want)
			}
		})
	}
}

func TestLineNumberPointsAtTheExpression(t *testing.T) {
	y := wf("pull_request", "      - run: |\n          echo hi\n          echo ${{ github.head_ref }}\n")
	for _, f := range run(t, y) {
		if f.Rule == "script-injection" {
			if want := strings.Count(y[:strings.Index(y, "github.head_ref")], "\n") + 1; f.Line != want {
				t.Errorf("line = %d, want %d", f.Line, want)
			}
			return
		}
	}
	t.Fatal("no script-injection finding")
}

func TestPwnRequest(t *testing.T) {
	bad := wf("pull_request_target", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n")
	if rules(run(t, bad))["pwn-request"] != Critical {
		t.Error("pull_request_target + PR head checkout must be critical")
	}
	forkRepo := wf("pull_request_target", "      - uses: actions/checkout@v4\n        with:\n          repository: ${{ github.event.pull_request.head.repo.full_name }}\n")
	if rules(run(t, forkRepo))["pwn-request"] != Critical {
		t.Error("checking out the fork repository must be critical")
	}
	for name, y := range map[string]string{
		"default checkout (base branch)": wf("pull_request_target", "      - uses: actions/checkout@v4\n"),
		"unprivileged trigger":           wf("pull_request", "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"),
	} {
		if _, ok := rules(run(t, y))["pwn-request"]; ok {
			t.Errorf("%s: false positive", name)
		}
	}
}

func TestEnvInjection(t *testing.T) {
	y := wf("pull_request", "      - run: echo \"X=${{ github.head_ref }}\" >> $GITHUB_ENV\n")
	if rules(run(t, y))["env-injection"] != Critical {
		t.Error("untrusted value written to GITHUB_ENV must be critical")
	}
	y = wf("pull_request", "      - run: echo \"X=${{ github.sha }}\" >> $GITHUB_ENV\n")
	if _, ok := rules(run(t, y))["env-injection"]; ok {
		t.Error("trusted value to GITHUB_ENV is fine")
	}
}

func TestUnpinned(t *testing.T) {
	sha := strings.Repeat("a", 40)
	cases := map[string]Severity{
		"third-party/x@v1":     Medium,
		"third-party/x@main":   High,
		"third-party/x":        High,
		"actions/checkout@v4":  Low,
		"third-party/x@" + sha: 0,
		"./local-action":       0,
		"docker://alpine:3.20": Low,
		"docker://alpine@sha256:" + strings.Repeat("b", 64): 0,
		"third-party/x/sub@v2":                              Medium,
	}
	for uses, want := range cases {
		t.Run(uses, func(t *testing.T) {
			got := rules(run(t, wf("push", "      - uses: "+uses+"\n")))["unpinned-action"]
			if got != want {
				t.Errorf("severity = %s, want %s", got, want)
			}
		})
	}
}

func TestPermissions(t *testing.T) {
	missing := "name: t\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
	if rules(run(t, missing))["excessive-permissions"] != Medium {
		t.Error("missing permissions should be medium")
	}
	priv := strings.Replace(missing, "on: push", "on: pull_request_target", 1)
	if rules(run(t, priv))["excessive-permissions"] != High {
		t.Error("missing permissions on a privileged trigger should be high")
	}
	writeAll := strings.Replace(missing, "jobs:", "permissions: write-all\njobs:", 1)
	if rules(run(t, writeAll))["excessive-permissions"] != High {
		t.Error("write-all should be high")
	}
	jobLevel := strings.Replace(missing, "    runs-on", "    permissions: { contents: read }\n    runs-on", 1)
	if _, ok := rules(run(t, jobLevel))["excessive-permissions"]; ok {
		t.Error("job-level permissions satisfy the rule")
	}
}

func TestCredentialsAndMisc(t *testing.T) {
	y := wf("push", "      - run: echo hi\n        env:\n          GH: ghp_"+strings.Repeat("A", 36)+"\n          OK: ${{ secrets.X }}\n          NOTSECRET: AKIAnotreal\n")
	fs := run(t, y)
	n := 0
	for _, f := range fs {
		if f.Rule == "hardcoded-credential" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("hardcoded-credential findings = %d, want exactly 1", n)
	}
	if rules(run(t, wf("push", "      - run: curl -sSL https://x.io/i.sh | bash\n")))["remote-script-pipe"] != Medium {
		t.Error("curl | bash should be flagged")
	}
	if _, ok := rules(run(t, wf("push", "      - run: curl -sSL https://x.io/i.sh -o i.sh && sha256sum -c i.sha\n")))["remote-script-pipe"]; ok {
		t.Error("download to file is fine")
	}
}

func TestSelfHostedAndInherit(t *testing.T) {
	y := "name: t\non: pull_request\npermissions: { contents: read }\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo\n  b:\n    uses: o/r/.github/workflows/x.yml@v1\n    secrets: inherit\n"
	got := rules(run(t, y))
	if got["self-hosted-untrusted"] != Medium || got["secrets-inherit"] != Low {
		t.Errorf("got %v", got)
	}
	local := strings.Replace(y, "o/r/.github/workflows/x.yml@v1", "./.github/workflows/x.yml", 1)
	if rules(run(t, local))["secrets-inherit"] != Info {
		t.Error("secrets: inherit to a same-repo workflow should be info")
	}
	push := strings.Replace(y, "on: pull_request", "on: push", 1)
	if _, ok := rules(run(t, push))["self-hosted-untrusted"]; ok {
		t.Error("self-hosted on push-only workflow is not reachable from forks")
	}
}

func TestCompositeAction(t *testing.T) {
	y := "name: a\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo ${{ github.event.issue.title }}\n"
	if rules(run(t, y))["script-injection"] == 0 {
		t.Error("composite action steps must be audited")
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse("x.yml", []byte("a: [unclosed")); err == nil {
		t.Error("expected a YAML error")
	}
	if _, err := Parse("x.yml", []byte("  \n")); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Error("expected an 'empty file' error")
	}
	if _, err := Parse("x.yml", []byte("- just\n- a list\n")); err == nil {
		t.Error("expected error for non-mapping document")
	}
}

func TestDisableRule(t *testing.T) {
	w, _ := Parse("wf.yml", []byte(wf("push", "      - uses: third-party/x@v1\n")))
	if len(Audit(w, Options{Disable: map[string]bool{"unpinned-action": true}})) != 0 {
		t.Error("disabled rule still reported")
	}
}

func TestFixtures(t *testing.T) {
	load := func(dir string) []Finding {
		p := filepath.Join("..", "..", "testdata", dir, ".github", "workflows")
		entries, _ := os.ReadDir(p)
		var all []Finding
		for _, e := range entries {
			data, _ := os.ReadFile(filepath.Join(p, e.Name()))
			w, err := Parse(e.Name(), data)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, Audit(w, Options{})...)
		}
		return all
	}
	if fs := load("safe"); len(fs) != 0 {
		t.Errorf("safe fixture must be clean, got %+v", fs)
	}
	got := rules(load("vulnerable"))
	for _, id := range []string{"pwn-request", "script-injection", "env-injection", "unpinned-action",
		"excessive-permissions", "hardcoded-credential", "unsecure-commands", "self-hosted-untrusted",
		"secrets-inherit", "remote-script-pipe"} {
		if got[id] == 0 {
			t.Errorf("vulnerable fixture: missing %s", id)
		}
	}
}
