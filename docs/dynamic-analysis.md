# Dynamic analysis

## Automated REMnux workflow

1. Register the sample and perform static triage.
2. Verify the clean VM snapshot, SSH, and isolation:

   ```powershell
   python harness.py remnux-check
   python harness.py remnux-prepare
   ```

3. Formulate a hypothesis and explicitly confirm execution:

   ```powershell
   python harness.py dynamic-remnux CASE-001 <sha256> `
     --execute-in-remnux --runtime auto --timeout 60 `
     --verdict unknown --analyst "Name"
   ```

4. Review the primary Evidence in `artifacts/dynamic/<sha256>/<run-id>`, then the card in `report/<sha256>`.
5. Do not issue a clean verdict based on a lack of activity: anti-analysis, missing dependencies, an excessively short timeout, or an unsuitable runtime are possible.

In the Go Web UI, the model can invoke the offer-only `marlen_dynamic_analysis`, after which a “Dynamic analysis” button appears in the chat. The invocation itself launches nothing: the user must use the button to open the standard dialog, check isolated VM, and enter `EXECUTE_IN_REMNUX`. During execution, the chat displays the server-side validation/connection/upload/execute/download/cleanup/card stages. The final card contains the runtime, exit, isolation, execution flags, Speakeasy summary, and links to Evidence; `--progress-json` is intended for the Go machine-readable NDJSON bridge, not for executing a different scenario.

For isolation and recovery details, see `remnux.md`.

## Native ELF

`runtime=native` executes the ELF as a Linux process under a separate unprivileged UID. `strace` records syscalls made in the guest VM, while PCAP shows actual packets within the permitted isolated network. Loopback is allowed for controlled services; new external connections are blocked.

## Windows PE through Speakeasy

`runtime=speakeasy` does not execute the PE as a process on a real Windows system. It emulates instructions and the Windows API:

- `speakeasy-report.json` — primary Evidence of emulated APIs;
- `strace.log` — actions of the emulator itself on Linux, not equivalent to a Windows syscall trace;
- `filesystem.json` and dropped files — only changes covered by the emulator/working directory;
- `unsupported_api`, unmapped memory, emulation errors, and early termination limit the conclusions.

Persistence, drivers, the real Windows registry, UAC, Windows services, browser credential theft, and full-featured C2 require a separate disposable Windows victim VM. Do not extrapolate the absence of behavior in Speakeasy to real Windows without qualification.

## Manual scenario in another VM

If a backend other than REMnux is used, create `artifacts/dynamic/<run-id>/run.json` from `run-template.json`. Record the VM/snapshot, OS, network, monitoring, permitted actions, timeout, and stop criteria. Disable shared folders, clipboard, drag-and-drop, and personal accounts. Do not use the real Internet by default.

## After execution

1. Stop the scenario according to the criteria and terminate the sample processes.
2. Compute SHA-256 hashes of the Evidence and register paths in `evidence/evidence.csv` as needed.
3. Describe data losses: filters, timeout, `download_skipped`, unsupported APIs, missing packets, and filesystem coverage.
4. Restore the victim VM to a clean snapshot after verifying the Evidence export. The prepared REMnux baseline retains the sandbox user, and `malre-lockdown.service` restores the firewall at boot; the backend deletes run directories after a verified download.

## Wording

- “In run-id …, syscall/API/packet … was observed” — observation.
- “This is likely persistence/C2 …” — inference with confidence and rationale.
- “Not observed in this 60-second Speakeasy run with unsupported API X” — a valid bounded negative.
- “C2 is absent” without qualifications — invalid.
