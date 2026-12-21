# YARA

Store custom rules and test sets here. For each rule, record its purpose, author, date, false-positive testing, and attribution limitations. A rule must not be treated as evidence of a malware family based solely on a name match.

Check:

```powershell
python harness.py run-tool CASE-001 <sha256> yara --rules ".\yara\rules.yar"
```

Do not run rules against an unrestricted set of real user files, and do not include live positive fixtures in the repository.
