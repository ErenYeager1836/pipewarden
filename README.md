# pipewarden

**Find the security holes in your GitHub Actions workflows before an attacker does.**

[![CI](https://github.com/ErenYeager1836/pipewarden/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/pipewarden/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.23%2B-00ADD8)
![License](https://img.shields.io/badge/license-MIT-green)

CI/CD pipelines run with write tokens and production secrets, and they run code from pull
requests, issues and third-party actions. Incidents like the 2025 `tj-actions/changed-files`
compromise (a moved tag leaked secrets from thousands of repos) show how a single workflow
line becomes a supply-chain breach. `pipewarden` reads your workflow YAML (no network, no
token) and reports exactly which line is exploitable and how to fix it.

```text
CRITICAL Privileged trigger checks out untrusted code  [pwn-request]
  .github/workflows/pr-bot.yml:18 (job greet)
  workflow runs on pull_request_target, issue_comment (write token and secrets) and checks out
  ref="${{ github.event.pull_request.head.sha }}", which is code from an untrusted pull request.
  fix: Split it in two: run untrusted code in an unprivileged `pull_request` workflow, and hand
  results to a privileged `workflow_run` workflow that never executes them.

CRITICAL Untrusted input interpolated into a script  [script-injection]
  .github/workflows/pr-bot.yml:21 (job greet)
  `${{ github.event.pull_request.title }}` is expanded into the script before it runs, so its
  value can inject commands. This workflow runs on pull_request_target, issue_comment ...
  fix: Pass it through an environment variable and quote it ...
```

## Rules

| Rule | Severity | CWE | Catches |
|---|---|---|---|
| `pwn-request` | critical | 829 | `pull_request_target` / `workflow_run` that checks out the PR head or fork repository |
| `script-injection` | high / critical | 94 | `${{ github.event.* }}` from issue titles, PR bodies, branch names, commit messages and comments expanded into `run:` or `github-script` |
| `env-injection` | critical | 94 | untrusted input written to `$GITHUB_ENV` / `$GITHUB_PATH` |
| `hardcoded-credential` | critical | 798 | GitHub, AWS, Slack, npm, Stripe tokens and private keys in the YAML |
| `unsecure-commands` | high | 94 | `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` |
| `unpinned-action` | high / medium / low | 829 | `uses:` not pinned to a 40-char SHA; branch refs rank highest, first-party `actions/*` lowest |
| `excessive-permissions` | high / medium | 250 | `write-all`, or no `permissions:` block (worse on privileged triggers) |
| `self-hosted-untrusted` | medium | 668 | self-hosted runner on a trigger reachable from forks |
| `remote-script-pipe` | medium | 494 | `curl ... \| bash` |
| `secrets-inherit` | low / info | 250 | `secrets: inherit` into a called workflow |

Severity follows exploitability. The same injection is `high` on `pull_request` (fork tokens
are read-only) and `critical` on `pull_request_target`, `issue_comment`, `workflow_run` and
other triggers that run with a write token and secrets.

## Install and use

```bash
go install github.com/ErenYeager1836/pipewarden/cmd/pipewarden@latest

pipewarden                          # audit ./.github/workflows and composite actions
pipewarden path/to/repo
pipewarden -format sarif -o pipewarden.sarif
pipewarden --min-severity medium --fail-on high
pipewarden --disable unpinned-action --disable secrets-inherit
pipewarden --list-rules
```

Exit codes: `0` clean, `1` a finding at or above `--fail-on` (default `high`), `2` usage error or
a workflow that could not be parsed (an unreadable file never passes silently).

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # lets the action upload findings to code scanning

jobs:
  pipewarden:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ErenYeager1836/pipewarden@v0
        with:
          fail-on: high
```

Findings appear in **Security > Code scanning** with the exact line.

| Input | Default | Purpose |
|---|---|---|
| `path` | `.` | Repository root, workflow directory or files (space-separated) |
| `min-severity` | `info` | Hide findings below this level |
| `fail-on` | `high` | Fail the job at or above this severity (`none` never fails on findings) |
| `disable` | | Rule IDs to skip, comma-separated |
| `upload-sarif` | `true` | Upload to code scanning (needs `security-events: write`) |

Outputs: `sarif-file` (path of the report) and `exit-code`.

### Without the Action

```bash
go install github.com/ErenYeager1836/pipewarden/cmd/pipewarden@latest
pipewarden -format sarif -o pipewarden.sarif --fail-on none
```

Flags may come before or after the paths (`pipewarden . --fail-on none` works).

## How it works

1. **Parse with positions.** YAML is parsed into a node tree (not plain maps), so a finding
   points at the exact line, including a line inside a multi-line `run: |` block.
2. **Model triggers, permissions and jobs.** A workflow's triggers decide severity: the same
   expression is more dangerous when the workflow runs with a write token.
3. **Match expressions, not strings.** Every `${{ ... }}` is extracted and checked against the
   contexts an outsider controls (title, body, head ref, commit message, ...). The same value
   passed through `env:` is not flagged, because that is the recommended fix.
4. **Context-aware rules.** `pwn-request` needs both a privileged trigger and a checkout of
   the PR head or fork repo, so a plain `pull_request_target` that checks out the base branch
   stays clean.

## Validation

Tested on inert fixtures in [`testdata/`](testdata) (a vulnerable workflow with every issue, and
a safe one that must produce nothing), and on real workflows: 41 workflows from
`actions/checkout`, `hashicorp/terraform`, `docker/compose` and `prometheus/prometheus`, plus 12
from six other public repositories. There were no high or critical findings on any of them.
Every medium finding was real (a third-party action pinned by tag, or a workflow with no
`permissions:` block).

## Limitations

- Static and per-file: it does not know your organization's default token permissions or branch
  protections, so "no `permissions:` block" is reported as medium, not high.
- Expressions are matched by name; values laundered through step outputs or `fromJSON` are not
  tracked.
- It does not resolve what a reusable workflow does, only how you call it.
- Pins are not auto-fixed (that needs network access to resolve tags to SHAs).

## Development

```bash
go test -race ./...
```

## License

MIT
