# REMnux backend

Harness управляет отдельной VirtualBox VM `remnux-noble-amd64-virtualbox` через VirtualBox CLI, SSH и SFTP. Windows-хост используется для orchestration и хранения Evidence, но не для запуска образца.

## Подключение и секреты

Публичные настройки — `config/harness.json`:

- SSH `127.0.0.1:2222`, пользователь `remnux`;
- VirtualBox NAT forwarding `127.0.0.1:2222 -> guest:22`;
- auto-start VM и ожидание SSH до 900 секунд (первая загрузка может быть долгой);
- upload/download limits;
- host key — `config/remnux_known_hosts`.

Пароль не хранится в публичном конфиге и не пишется в журналы. Локальный Git-ignored файл `config/remnux.local.json`:

```json
{
  "host": "127.0.0.1",
  "port": 2222,
  "username": "remnux",
  "password": "замените-на-локальный-пароль"
}
```

Альтернатива — переменная `MALRE_REMNUX_PASSWORD`. При смене SSH host key подключение отклоняется; не удаляйте `remnux_known_hosts` автоматически. Сначала установите причину смены ключа, затем явно закрепите новый ключ.

## Проверка и подготовка

Windows installer включает мастер первой настройки, который может записать локальный SSH password и вызвать `remnux-prepare` по явному выбору пользователя. Скачивание/импорт VM и VirtualBox остаются отдельными шагами, а prepare не является их заменой. См. [Windows installer](windows-installer.md).

```powershell
python harness.py remnux-check
python harness.py remnux-prepare
```

`remnux-check` проверяет SSH, sudo, Python, `iptables`, `tcpdump`, `strace`, `setpriv`, `file`, Speakeasy и дополнительные REMnux tools. Он не запускает образец.

`remnux-prepare` загружает runner в `/var/tmp/malre-runs`, затем под root:

1. Создаёт системного пользователя `malre-sandbox` без home и login shell.
2. Создаёт/обновляет только цепочку `MALRE_OUTPUT` и помещает её jump первым в `OUTPUT`; другие цепочки не очищаются.
3. Разрешает loopback и `ESTABLISHED,RELATED` (включая ответы на входящий SSH).
4. Блокирует остальные новые исходящие соединения.
5. От sandbox user проверяет, что соединение к документационному `192.0.2.1:80` заблокировано.
6. Устанавливает и включает `malre-lockdown.service`, восстанавливающий ту же цепочку на ранней загрузке.
7. Сохраняет `config/remnux-preflight.json` и удаляет remote run.

Firewall остаётся включён после анализа. Следовательно, REMnux tools, которым нужен Internet/download, в prepared state не смогут выходить в сеть. Обновления выполняйте в отдельном maintenance режиме, затем снова запускайте `remnux-prepare`.

## AI-authored Python в Sandbox

OpenCode custom agent `marlen` видит прямой tool `marlen_python`, но его вызов не запускает код на хосте. Handler сначала применяет `marlen_python_approve` с ресурсом `case:sample-sha256:script-sha256`. В `Ask always` в UI нужно проверить source preview и выбрать `once`; `always` не поддерживается. В `Ask if needed` и `Never ask` это REMnux permission разрешается автоматически, но network lockdown и все лимиты остаются обязательными. При `reject` или deny Python process и case artifacts не создаются.

Низкоуровневый CLI принимает source как **данные через stdin**:

```powershell
'import sys, hashlib; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' | python harness.py --root . ai-python CASE-001 <sha256> --execute-in-remnux --timeout 60 --json
```

```bash
printf '%s\n' 'import sys, hashlib; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' | python3 harness.py --root . ai-python CASE-001 <sha256> --execute-in-remnux --timeout 60 --json
```

Скрипт получает sample как `sys.argv[1]` и `MALRE_SAMPLE_PATH`, изолированный `MALRE_WORK_DIR`, optional `MALRE_RESULT_PATH` для JSON до 1 MiB. Исполняется `/usr/bin/python3 -I -B` под `malre-sandbox` с `no_new_privs`, scrubbed env и timeout 1–300. Trusted runner проверяет uploaded script/sample SHA-256 и повторно применяет lockdown непосредственно перед `Popen`. stdout/stderr сохраняют максимум 64 KiB каждый. Host execution fallback отсутствует.

Evidence: `cases/<CASE>/artifacts/ai-python/<sha256>/<run-id>/script.py`, `provenance.json`, `result.json`. Исходник read-only, output остаётся untrusted. AI/dynamic/archive/prepare используют общую OS-backed `config/remnux-run.lock` для сериализации между Go, CLI и OpenCode plugin. Timeout/transport не всегда доказывают, что remote process не запустился; это явно отмечается в result и может требовать ручной проверки VM. VM escape и loopback/established SSH limitations остаются теми же.

## Dynamic run

```powershell
python harness.py dynamic-remnux CASE-001 <sha256> `
  --execute-in-remnux --runtime auto --timeout 60 `
  --analyst "Имя" --verdict unknown
```

Runtime:

| Magic bytes | Runtime | Что происходит |
|---|---|---|
| `7f 45 4c 46` (ELF) | `native` | Непосредственный Linux exec под `malre-sandbox` |
| `MZ` | `speakeasy` | Эмуляция Windows PE через Speakeasy, JSON API report |
| Другие | отказ | Native execution не производится |

Дополнительно можно задать `--runtime native` или `--runtime speakeasy`; несоответствие magic bytes отклоняется до SSH. Для настоящего Windows-поведения PE требуется отдельная Windows victim VM (например, подготовленная Flare VM), а не Speakeasy.

## Изоляция и сбор

- Run area: `/var/tmp/malre-runs/<run-id>`; домашний каталог `remnux` недоступен sandbox user.
- `work`, HOME и TMPDIR принадлежат только sandbox user; sample root-owned `0555`.
- `no_new_privs`, пустое окружение с минимальными PATH/HOME/TMPDIR/LANG.
- `timeout` 1–300 секунд и принудительное завершение процессов sandbox user.
- `strace -f` для process/file/network syscalls.
- `tcpdump` на `any`, SSH port 22 исключён из PCAP.
- Speakeasy: `-q`, `--no-mp`, dropped files directory и JSON report.
- Коды 125/126/127 — `execution_failed`, а не успешное поведение образца; 124 — `completed_timeout`.

После завершения harness скачивает `result.json`, stdout/stderr, strace, PCAP, capinfos, process snapshots, filesystem inventory и Speakeasy report. Каждый скачанный файл сверяется по SHA-256. Только после этого remote run удаляется. Oversized файлы пропускаются и перечисляются в `download_skipped`; пропуск не скрывается.

## Результат

```text
cases/<CASE>/artifacts/dynamic/<sha256>/<run-id>/
  result.json
  stdout.txt / stderr.txt
  strace.log
  network.pcap / capinfos.txt
  filesystem.json
  processes-before.txt / processes-after.txt
  speakeasy-report.json       # только для PE
  controller.stdout.txt / controller.stderr.txt
```

Карточка `report/<sha256>/...pdf` обновляется автоматически. Локальный `case.json` получает run-id и статус, `logs/events.jsonl` и `evidence/timeline.csv` — событие завершения. Для archive analysis `host_started_utc`/`host_finished_utc` являются authoritative timestamps orchestration; guest `started_utc`/`finished_utc` сохраняются отдельно, чтобы clock skew VM не подменял chain-of-custody.

## Recovery

- `ECONNREFUSED 127.0.0.1:2222`: VM выключена или NAT forwarding отсутствует. Harness попробует запустить VM автоматически.
- TCP открыт, но нет SSH banner: VM ещё загружается либо `ssh` не active. Проверьте консоль VM и `systemctl status ssh`.
- Host key rejected: не обходите проверку; сначала выясните, почему ключ изменился.
- `speakeasy` сообщает `No module named pkg_resources`: в проверенной установке исправлено закреплением `/opt/speakeasy/bin/python -m pip install 'setuptools<81'` под sudo. Текущая рабочая версия — 80.10.2.
- Command timeout: не повторяйте вслепую. Проверьте процессы и `result.json` в remote run; runner имеет собственный watchdog.
- `execution_failed` 126/127: проверьте traverse/read/execute permissions и stderr; это не поведение и не verdict образца.

## Baseline snapshot

Подготовленное состояние сохранено в VirtualBox snapshot `MALRE prepared 2026-12-03` (UUID `30497653-eea7-4ac7-830c-0921b37792dc`). В него входят sandbox user, persistent lockdown service, исправленный Speakeasy и отключённые clipboard/drag-and-drop.

Backend удаляет remote run и процессы sandbox user, но **не восстанавливает snapshot автоматически**. После реального подозрительного/вредоносного запуска, особенно при возможном privilege escalation, вернитесь к этому snapshot через VirtualBox после проверки скачанных Evidence. Не восстанавливайте snapshot до завершения download, иначе несохранённые удалённые данные будут потеряны.

MCP REMnux и собственный SSH backend могут использовать одну VM одновременно. Не запускайте несколько dynamic runs параллельно: firewall и sandbox user общие, а изоляция отдельных экспериментов в этом режиме не гарантируется.
