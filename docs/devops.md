# DevOps and CI

## Pull Request CI

`.github/workflows/ci.yml` runs on every `push` and `pull_request`. Stale runs for the same branch or PR are canceled through `concurrency`. Pip, Go, and npm are cached; the npm cache accounts for `sidecar/package-lock.json` and `desktop/package-lock.json`.

Checks are divided into independent jobs:

- Python unit tests: Ubuntu and Windows, Python 3.10–3.13;
- Python static checks: Ruff (`E4/E7/E9/F`) and `compileall`;
- Go: `gofmt`, `go test ./...`, `go vet ./...` on Ubuntu and Windows with Go 1.25;
- JavaScript: `node --check`, sidecar, UI, and desktop tests on Ubuntu and Windows with Node.js 22;
- Gitleaks: secrets throughout the Git history;
- Trivy: dependency vulnerabilities, secrets, and filesystem misconfigurations, failing on HIGH/CRITICAL.

`.github/workflows/codeql.yml` separately analyzes Go, Python, and JavaScript/TypeScript on push, PR, manual dispatch, and a weekly schedule. All Actions are pinned to commit SHAs. `.github/dependabot.yml` checks Go modules, both npm projects, Python dependencies, and GitHub Actions weekly.

## Required checks

For `main`, enable “Require status checks to pass” in GitHub Rulesets/Branch protection and select every matrix job variant:

- `Python tests (3.10 … 3.13, ubuntu-latest/windows-latest)`;
- `Go tests (ubuntu-latest/windows-latest)`;
- `JavaScript tests (ubuntu-latest/windows-latest)`;
- `Python static checks`;
- `Gitleaks`;
- `Trivy filesystem scan`;
- `Analyze (go)`, `Analyze (python)`, `Analyze (javascript-typescript)` from CodeQL.

“Require branches to be up to date before merging” is also recommended. The release workflow must not be required for PRs: it runs on tags and manually.

## Local run

```bash
python -m pip install -e ".[pe,remnux,report,docx,dev]"
python -m unittest discover -s tests -v
python -m ruff check .
python -m compileall -q harness.py src tests tools

gofmt -l .
go test ./...
go vet ./...

npm ci --prefix sidecar
npm ci --prefix desktop
npm test --prefix sidecar
node --test internal/marlen/static/app.test.mjs
npm test --prefix desktop
```

For a local JS-only run, set `ELECTRON_SKIP_BINARY_DOWNLOAD=1` before `npm ci --prefix desktop`.

## Security boundary

GitHub-hosted runners use only synthetic fixtures. CI does not execute samples under investigation, macros, or extracted payloads; connect to REMnux; or use production secrets. VM integration and dynamic analysis require a separate isolated disposable self-hosted runner and are not part of this workflow.
