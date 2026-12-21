# REMnux backend

The harness manages a dedicated REMnux VM through the VirtualBox CLI or QEMU/KVM through libvirt (`virsh`), SSH, and SFTP. The host is used for orchestration and Evidence storage, but not for executing the sample. The default is the VirtualBox VM `remnux-noble-amd64-virtualbox`; libvirt is enabled explicitly through `vm_backend=libvirt`.

## QEMU/KVM + libvirt (Linux)

On a Linux host with QEMU/KVM, an existing libvirt domain can be used. The backend does not create a VM or network automatically: provisioning is performed separately, and MARLEN only reads the state and, with `auto_start_vm=true`, starts/resumes the specified domain through `virsh` without a shell and without host-side `sudo`.

Example Git-ignored `config/remnux.local.json`:

```json
{
  "vm_backend": "libvirt",
  "vm_name": "remnux-noble-amd64-qemu",
  "virsh": "virsh",
  "libvirt_uri": "qemu:///system",
  "host": "192.168.153.50",
  "port": 22,
  "username": "remnux",
  "password": "replace-with-local-password"
}
```

This setup uses a dedicated libvirt network, `marlen-isolated`, without `<forward>` and without a bridge to the LAN. In the tested QEMU VM, Netplan configures static `192.168.153.50/24` on `ens3` without a gateway or DNS. SSH connects directly from the host to guest port 22; VirtualBox NAT forwarding is not needed. VNC is available only on `127.0.0.1`. Do not add shared folders, host filesystem passthrough, USB, clipboard, or drag-and-drop. The guest `MARLEN_OUTPUT` remains a mandatory second barrier even with an isolated libvirt network.

The official REMnux Proxmox QCOW2 can be used as a QEMU disk after verifying its SHA-256 against the [download page](https://docs.remnux.org/install-distro/get-virtual-appliance). Recommended settings: 2 vCPUs, 4 GiB RAM, SeaBIOS, VirtIO SCSI, and VirtIO network. Switching from VirtualBox to a new VM is treated as a machine change: the old snapshot and SSH host key are not carried over automatically.

## Connection and Secrets

Public settings are in `config/harness.json`:

- SSH `127.0.0.1:2222`, user `remnux`;
- VirtualBox NAT forwarding `127.0.0.1:2222 -> guest:22`;
- automatic VM startup and an SSH wait of up to 900 seconds (the first boot may take a long time);
- upload/download limits;
- host key — `config/remnux_known_hosts`.

The password is not stored in the public config or written to logs. Local Git-ignored file `config/remnux.local.json`:

```json
{
  "host": "127.0.0.1",
  "port": 2222,
  "username": "remnux",
  "password": "replace-with-local-password"
}
```

The alternative is the `MARLEN_REMNUX_PASSWORD` environment variable. If the SSH host key changes, the connection is rejected; do not delete `remnux_known_hosts` automatically. First determine why the key changed, then explicitly pin the new key.

## Verification and Preparation

The Windows installer includes a first-run wizard that can save the local SSH password and invoke `remnux-prepare` upon an explicit user choice. VM download/import and VirtualBox remain separate steps, and prepare is not a substitute for them. See [Windows installer](windows-installer.md).

```powershell
python harness.py remnux-check
python harness.py remnux-prepare
```

`remnux-check` checks SSH, sudo, Python, `iptables`, `tcpdump`, `strace`, `setpriv`, `file`, Speakeasy, and additional REMnux tools. It does not execute the sample.

`remnux-prepare` uploads the runner to `/var/tmp/malre-runs`, then, as root:

1. Creates the `malre-sandbox` system user without a home directory or login shell.
2. Creates/updates only the `MARLEN_OUTPUT` chain and places its jump first in `OUTPUT`; other chains are not flushed.
3. Allows loopback and `ESTABLISHED,RELATED` (including responses to inbound SSH).
4. Blocks all other new outbound connections.
5. As the sandbox user, verifies that a connection to the documentation address `192.0.2.1:80` is blocked.
6. Installs and enables `malre-lockdown.service`, which restores the same chain early in boot.
7. Saves `config/remnux-preflight.json` and deletes the remote run.

The firewall remains enabled after analysis. Therefore, REMnux tools that require Internet/download access cannot access the network in the prepared state. Perform updates in a separate maintenance mode, then run `remnux-prepare` again.

## AI-Authored Python in the Sandbox

The OpenCode custom agent `marlen` sees the direct tool `marlen_python`, but invoking it does not run code on the host. The handler first applies `marlen_python_approve` with the resource `case:sample-sha256:script-sha256`. In `Ask always`, the source preview must be reviewed in the UI and `once` selected; `always` is not supported. In `Ask if needed` and `Never ask`, this REMnux permission is granted automatically, but network lockdown and all limits remain mandatory. On `reject` or deny, neither the Python process nor case artifacts are created.

The low-level CLI accepts source as **data through stdin**:

```powershell
'import sys, hashlib; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' | python harness.py --root . ai-python CASE-001 <sha256> --execute-in-remnux --timeout 60 --json
```

```bash
printf '%s\n' 'import sys, hashlib; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' | python3 harness.py --root . ai-python CASE-001 <sha256> --execute-in-remnux --timeout 60 --json
```

The script receives the sample as `sys.argv[1]` and `MARLEN_SAMPLE_PATH`, an isolated `MARLEN_WORK_DIR`, and an optional `MARLEN_RESULT_PATH` for JSON up to 1 MiB. It is executed as `/usr/bin/python3 -I -B` under `malre-sandbox` with `no_new_privs`, a scrubbed environment, and a timeout of 1–300 seconds. The trusted runner verifies the uploaded script/sample SHA-256 and reapplies lockdown immediately before `Popen`. stdout/stderr each retain a maximum of 64 KiB. There is no host execution fallback.

Evidence: `cases/<CASE>/artifacts/ai-python/<sha256>/<run-id>/script.py`, `provenance.json`, `result.json`. The source is read-only, and output remains untrusted. AI/dynamic/archive/prepare use the shared OS-backed `config/remnux-run.lock` to serialize operations across Go, the CLI, and the OpenCode plugin. A timeout/transport error does not always prove that the remote process did not start; this is explicitly noted in the result and may require a manual VM check. The VM escape and loopback/established SSH limitations remain unchanged.

## Dynamic Run

```powershell
python harness.py dynamic-remnux CASE-001 <sha256> `
  --execute-in-remnux --runtime auto --timeout 60 `
  --analyst "Name" --verdict unknown
```

Runtime:

| Magic Bytes | Runtime | Behavior |
|---|---|---|
| `7f 45 4c 46` (ELF) | `native` | Direct Linux execution under `malre-sandbox` |
| `MZ` | `speakeasy` | Windows PE emulation through Speakeasy, JSON API report |
| Other | Rejected | No native execution is performed |

Optionally, `--runtime native` or `--runtime speakeasy` can be specified; a magic-byte mismatch is rejected before SSH. Actual Windows PE behavior requires a separate Windows victim VM (for example, a prepared Flare VM), not Speakeasy.

## Isolation and Collection

- Run area: `/var/tmp/malre-runs/<run-id>`; the `remnux` home directory is inaccessible to the sandbox user.
- `work`, HOME, and TMPDIR are owned only by the sandbox user; the sample is root-owned `0555`.
- `no_new_privs`, an empty environment with minimal PATH/HOME/TMPDIR/LANG.
- `timeout` of 1–300 seconds and forced termination of the sandbox user's processes.
- `strace -f` for process/file/network syscalls.
- `tcpdump` on `any`, with SSH port 22 excluded from the PCAP.
- Speakeasy: `-q`, `--no-mp`, dropped-files directory, and JSON report.
- Codes 125/126/127 indicate `execution_failed`, not successful sample behavior; 124 indicates `completed_timeout`.

After completion, the harness downloads `result.json`, stdout/stderr, strace, PCAP, capinfos, process snapshots, filesystem inventory, and the Speakeasy report. Each downloaded file is verified by SHA-256. Only then is the remote run deleted. Oversized files are skipped and listed in `download_skipped`; the omission is not hidden.

## Result

```text
cases/<CASE>/artifacts/dynamic/<sha256>/<run-id>/
  result.json
  stdout.txt / stderr.txt
  strace.log
  network.pcap / capinfos.txt
  filesystem.json
  processes-before.txt / processes-after.txt
  speakeasy-report.json       # PE only
  controller.stdout.txt / controller.stderr.txt
```

The `report/<sha256>/...pdf` card is updated automatically. The local `case.json` receives the run-id and status, and `logs/events.jsonl` and `evidence/timeline.csv` receive a completion event. For archive analysis, `host_started_utc`/`host_finished_utc` are the authoritative orchestration timestamps; guest `started_utc`/`finished_utc` are stored separately so that VM clock skew cannot replace the chain-of-custody timestamps.

## Recovery

- `ECONNREFUSED 127.0.0.1:2222`: the VM is powered off or NAT forwarding is missing. The harness will attempt to start the VM automatically.
- TCP is open but there is no SSH banner: the VM is still booting or `ssh` is not active. Check the VM console and `systemctl status ssh`.
- Host key rejected: do not bypass verification; first determine why the key changed.
- `speakeasy` reports `No module named pkg_resources`: in the tested installation, this was fixed by pinning `/opt/speakeasy/bin/python -m pip install 'setuptools<81'` under sudo. The current working version is 80.10.2.
- Command timeout: do not retry blindly. Check the processes and `result.json` in the remote run; the runner has its own watchdog.
- `execution_failed` 126/127: check traverse/read/execute permissions and stderr; this is neither sample behavior nor a sample verdict.

## Baseline Snapshot

The prepared state is saved in VirtualBox snapshot `MARLEN prepared 2026-12-03` (UUID `30497653-eea7-4ac7-830c-0921b37792dc`). It includes the sandbox user, persistent lockdown service, fixed Speakeasy, and disabled clipboard/drag-and-drop.

For QEMU/KVM, a separate offline snapshot, `MARLEN prepared QEMU 2026-12-15`, has been created: static isolated IP, SSH, sandbox user, and persistent lockdown, with no samples executed. Restore it with `virsh --connect=qemu:///system snapshot-revert --domain remnux-noble-amd64-qemu --snapshotname "MARLEN prepared QEMU 2026-12-15"`.

The backend deletes the remote run and sandbox user's processes, but **does not restore the snapshot automatically**. After an actual suspicious/malicious run, especially with possible privilege escalation, revert to the appropriate clean snapshot after verifying the downloaded Evidence. Do not restore the snapshot before the download completes, or unsaved remote data will be lost.

MCP REMnux and the built-in SSH backend can use the same VM simultaneously. Do not run multiple dynamic runs in parallel: the firewall and sandbox user are shared, and isolation between individual experiments is not guaranteed in this mode.
