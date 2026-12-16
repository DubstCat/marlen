# DevOps и CI

## Pull Request CI

`.github/workflows/ci.yml` запускается на каждый `push` и `pull_request`. Устаревшие запуски для той же ветки или PR отменяются через `concurrency`. Кешируются pip, Go и npm; npm-кеш учитывает `sidecar/package-lock.json` и `desktop/package-lock.json`.

Проверки разделены на самостоятельные jobs:

- Python unit tests: Ubuntu и Windows, Python 3.10–3.13;
- Python static checks: Ruff (`E4/E7/E9/F`) и `compileall`;
- Go: `gofmt`, `go test ./...`, `go vet ./...` на Ubuntu и Windows с Go 1.25;
- JavaScript: `node --check`, sidecar, UI и desktop tests на Ubuntu и Windows с Node.js 22;
- Gitleaks: секреты во всей Git-истории;
- Trivy: уязвимости зависимостей, секреты и misconfiguration в filesystem, с ошибкой на HIGH/CRITICAL.

`.github/workflows/codeql.yml` отдельно анализирует Go, Python и JavaScript/TypeScript на push, PR, вручную и еженедельно. Все Actions закреплены по commit SHA. `.github/dependabot.yml` еженедельно проверяет Go modules, оба npm-проекта, Python dependencies и GitHub Actions.

## Required checks

Для `main` в GitHub Rulesets/Branch protection следует включить «Require status checks to pass» и выбрать все варианты matrix jobs:

- `Python tests (3.10 … 3.13, ubuntu-latest/windows-latest)`;
- `Go tests (ubuntu-latest/windows-latest)`;
- `JavaScript tests (ubuntu-latest/windows-latest)`;
- `Python static checks`;
- `Gitleaks`;
- `Trivy filesystem scan`;
- `Analyze (go)`, `Analyze (python)`, `Analyze (javascript-typescript)` из CodeQL.

Также рекомендуется «Require branches to be up to date before merging». Release-workflow не должен быть обязательным для PR: он запускается по тегам и вручную.

## Локальный запуск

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

Для локального JS-only прогона можно задать `ELECTRON_SKIP_BINARY_DOWNLOAD=1` перед `npm ci --prefix desktop`.

## Граница безопасности

GitHub-hosted runners используют только синтетические fixtures. CI не запускает исследуемые образцы, макросы или извлечённые payload, не подключается к REMnux и не использует production-секреты. VM integration и dynamic analysis требуют отдельного изолированного disposable self-hosted runner и не входят в этот workflow.
