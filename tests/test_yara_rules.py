from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

import _helpers  # noqa: F401
from _helpers import WorkspaceTestCase
from malware_harness.assets import recursive_runner
from malware_harness.util import HarnessError, sha256_bytes
from malware_harness.yara_rules import (
    _build_tar,
    _pattern_matches,
    build_rule_package,
    fetch_yara_rules,
    source_status,
)


def make_tar(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class RuleSourceTests(WorkspaceTestCase):
    def write_sources(self, sources: dict) -> None:
        path = self.root / "config" / "yara-sources.json"
        path.write_text(json.dumps({
            "schema_version": 1,
            "default_sources": list(sources),
            "sources": sources,
        }), encoding="utf-8")

    def test_glob_patterns_include_root_level_rule_files(self):
        self.assertTrue(_pattern_matches("index.yar", "**/*.yar"))
        self.assertTrue(_pattern_matches("malware/a.yar", "**/*.yar"))
        self.assertTrue(_pattern_matches("a.yara", "**/*.yara"))
        self.assertFalse(_pattern_matches("a.txt", "**/*.yar"))

    def test_local_package_is_deterministic_and_namespaced(self):
        rule = b'rule test_rule { strings: $a = "marlen" condition: $a }\n'
        rules_dir = self.root / "yara"
        rules_dir.mkdir()
        (rules_dir / "local.yar").write_bytes(rule)
        self.write_sources({
            "local": {"name": "Local", "kind": "local", "path": "yara/local.yar"},
        })
        first = build_rule_package(self.workspace)
        second = build_rule_package(self.workspace)
        self.assertTrue(first["enabled"])
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(first["archive"], second["archive"])
        source = first["plan"]["sources"][0]
        self.assertEqual(source["id"], "local")
        self.assertEqual(source["root"], "sources/local")
        self.assertEqual(source["entrypoints"], ["local.yar"])
        member = "sources/local/local.yar"
        self.assertEqual(first["plan"]["files"][member], sha256_bytes(rule))
        with tarfile.open(fileobj=io.BytesIO(first["archive"]), mode="r:gz") as archive:
            self.assertEqual(archive.getnames(), [member])
        self.assertEqual(first["plan"]["policy"], "unpacked_content_only")

    def test_disabled_and_missing_sources_are_reported_not_fatal(self):
        self.write_sources({"local": {"kind": "local", "path": "yara/missing.yar"}})
        missing = build_rule_package(self.workspace)
        self.assertFalse(missing["enabled"])
        self.assertEqual(missing["reason"], "no_rules")
        config_path = self.root / "config" / "harness.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["yara"] = {"enabled": False}
        config_path.write_text(json.dumps(config), encoding="utf-8")
        from malware_harness.workspace import Workspace
        workspace = Workspace(self.root)
        self.assertEqual(build_rule_package(workspace)["reason"], "disabled")

    def test_remote_fetch_verifies_hash_extracts_rules_and_blocks_traversal(self):
        rule = b'rule remote_rule { condition: true }\n'
        payload = make_tar({
            "repo-main/rules/a.yar": rule,
            "repo-main/README.md": b"docs",
            "repo-main/rules/notes.txt": b"not a rule",
        })
        digest = sha256_bytes(payload)
        self.write_sources({
            "remote": {
                "kind": "remote",
                "url": "https://codeload.github.com/example/rules/tar.gz/main",
                "archive_sha256": digest,
                "archive_bytes": len(payload),
                "strip_components": 1,
                "rules_root": "rules",
                "include": ["**/*.yar"],
                "entrypoints": ["**/*.yar"],
            },
        })
        calls = []

        def downloader(url, expected_sha256, expected_bytes):
            calls.append((url, expected_sha256, expected_bytes))
            return payload

        result = fetch_yara_rules(self.workspace, ["remote"], downloader=downloader)
        self.assertEqual(result["failed"], 0)
        record = result["sources"][0]
        self.assertEqual(record["status"], "installed")
        self.assertEqual(record["file_count"], 1)
        installed = self.root / "yara" / "vendor" / "remote"
        self.assertEqual((installed / "rules" / "a.yar").read_bytes(), rule)
        self.assertFalse((installed / "README.md").exists())
        manifest = json.loads((installed / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["archive_sha256"], digest)
        self.assertEqual(manifest["rules_root"], "rules")

        again = fetch_yara_rules(self.workspace, ["remote"], downloader=downloader)
        self.assertEqual(again["sources"][0]["status"], "already_installed")
        self.assertEqual(len(calls), 1)
        package = build_rule_package(self.workspace)
        self.assertTrue(package["enabled"])
        self.assertEqual(package["plan"]["sources"][0]["entrypoints"], ["a.yar"])

        bad = payload[:-4] + b"xxxx"
        forced = fetch_yara_rules(self.workspace, ["remote"], force=True, downloader=lambda *args: bad)
        self.assertEqual(forced["sources"][0]["status"], "error")
        self.assertIn("SHA-256", forced["sources"][0]["error"])

        evil = make_tar({"repo-main/rules/../../evil.yar": rule})
        evil_digest = sha256_bytes(evil)
        self.write_sources({
            "remote": {
                "kind": "remote",
                "url": "https://codeload.github.com/example/rules/tar.gz/main",
                "archive_sha256": evil_digest,
                "strip_components": 1,
                "rules_root": "rules",
            },
        })
        rejected = fetch_yara_rules(self.workspace, ["remote"], force=True, downloader=lambda *args: evil)
        self.assertEqual(rejected["sources"][0]["status"], "error")
        self.assertFalse((self.root / "yara" / "evil.yar").exists())

    def test_unknown_source_is_rejected(self):
        self.write_sources({"local": {"kind": "local", "path": "yara/local.yar"}})
        with self.assertRaises(HarnessError):
            fetch_yara_rules(self.workspace, ["does-not-exist"])

    def test_status_lists_installed_sources(self):
        status = source_status(self.workspace)
        self.assertEqual(status["policy"], "unpacked_content_only")
        self.assertTrue(any(source["id"] == "marlen" for source in status["sources"]))


class YaraOutputParsingTests(unittest.TestCase):
    def test_namespaces_tags_meta_and_strings_are_bounded(self):
        text = (
            'community:powershell [demo,script] [description="Generic \\"PowerShell\\"",score=7] /tmp/target.bin\n'
            "0x0:$a: powershell\n"
            "0x1f:$b: https://example.invalid/payload\n"
            "not a rule line\n"
        )
        matches = recursive_runner.parse_yara_output(text, "/tmp/target.bin")
        self.assertEqual(len(matches), 1)
        match = matches[0]
        self.assertEqual(match["namespace"], "community")
        self.assertEqual(match["rule"], "powershell")
        self.assertEqual(match["tags"], ["demo", "script"])
        self.assertEqual(match["meta"]["score"], 7)
        self.assertIn("PowerShell", match["meta"]["description"])
        self.assertEqual(match["strings"][0]["offset"], 0)
        self.assertEqual(match["strings"][1]["data"], "https[://]example[.]invalid/payload")


@unittest.skipIf(os.name == "nt", "the REMnux guest is Linux; yara/yarac stubs are POSIX shell scripts")
class AnalyzerYaraIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="marlen-yara-runner-test-")
        self.root = Path(self.temporary.name)
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.write_stub("yara", (
            "#!/bin/sh\n"
            'if [ "$1" = "--version" ]; then echo "4.5.0"; exit 0; fi\n'
            "for last; do :; done\n"
            "printf 'test:SYNTHETIC [demo] [author=\"test\",score=5] %s\\n0x0:$a: powershell\\n' \"$last\"\n"
            "exit 0\n"
        ))
        self.write_stub("yarac", (
            "#!/bin/sh\n"
            "for last; do :; done\n"
            "printf compiled > \"$last\"\n"
            "exit 0\n"
        ))
        self.rule = b'rule synthetic { strings: $a = "powershell" condition: $a }\n'
        self.plan = {
            "schema_version": 1,
            "enabled": True,
            "digest": "a" * 64,
            "cache_base": str(self.root / "cache"),
            "archive": "yara-rules.tar.gz",
            "sources": [{"id": "test", "root": "sources/test", "entrypoints": ["rules.yar"]}],
            "files": {"sources/test/rules.yar": sha256_bytes(self.rule)},
            "scan": {"max_matches": 20, "timeout_seconds": 20, "compile_timeout_seconds": 20, "budget_seconds": 60},
        }
        (self.root / "yara-rules.tar.gz").write_bytes(_build_tar([("sources/test/rules.yar", self.rule)]))
        self.old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = str(self.bin) + os.pathsep + self.old_path

    def tearDown(self) -> None:
        os.environ["PATH"] = self.old_path
        for path in self.root.rglob("*"):
            if path.is_file():
                try:
                    path.chmod(stat.S_IWRITE)
                except OSError:
                    pass
        self.temporary.cleanup()

    def write_stub(self, name: str, content: str) -> None:
        path = self.bin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def analyze(self, data: bytes, name: str = "sample.bin", plan=None):
        self.run_index = getattr(self, "run_index", 0) + 1
        run_dir = self.root / f"run-{self.run_index}"
        run_dir.mkdir()
        (run_dir / "yara-rules.tar.gz").write_bytes((self.root / "yara-rules.tar.gz").read_bytes())
        artifacts = run_dir / "artifacts"
        artifacts.mkdir()
        source = run_dir / name
        source.write_bytes(data)
        analyzer = recursive_runner.Analyzer(
            source,
            artifacts,
            {"schema_version": 1, "strategies": []},
            None,
            yara_plan=self.plan if plan is None else plan,
        )
        analyzer.started = recursive_runner.utc_now()
        return analyzer.run()

    @staticmethod
    def zip_fixture() -> bytes:
        import zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("script.ps1", b"powershell -enc synthetic\n")
            archive.writestr("notes.txt", b"nothing\n")
        return buffer.getvalue()

    def test_archives_are_skipped_and_unpacked_children_are_scanned(self):
        result = self.analyze(self.zip_fixture(), "bundle.zip")
        yara = result["yara"]
        self.assertTrue(yara["enabled"])
        self.assertEqual(yara["cache"], "miss")
        self.assertEqual(yara["match_count"], 1)
        self.assertEqual(yara["matched_rules"][0]["rule"], "SYNTHETIC")
        self.assertEqual(yara["skipped_archive_nodes"], 1)
        root = result["nodes"][0]
        self.assertEqual(root["analysis"]["yara"]["status"], "skipped_archive_container")
        children = [node for node in result["nodes"] if node["parent_id"] == root["node_id"]]
        self.assertTrue(children)
        for child in children:
            self.assertEqual(child["analysis"]["yara"]["status"], "matched")
            self.assertEqual(child["analysis"]["yara"]["matches"][0]["meta"]["author"], "test")

        cached = self.analyze(self.zip_fixture(), "bundle-again.zip")
        self.assertEqual(cached["yara"]["cache"], "hit")
        self.assertEqual(cached["yara"]["match_count"], 1)

    def test_plain_sample_is_scanned_and_disabled_plan_skips_yara(self):
        result = self.analyze(b"powershell -enc synthetic\n", "script.ps1")
        self.assertEqual(result["nodes"][0]["analysis"]["yara"]["status"], "matched")
        disabled = self.analyze(b"text\n", "notes.txt", plan={"enabled": False})
        self.assertFalse(disabled["yara"]["enabled"])
        self.assertNotIn("yara", disabled["nodes"][0]["analysis"])

    def test_package_hash_mismatch_disables_yara_without_failing_analysis(self):
        (self.root / "yara-rules.tar.gz").write_bytes(_build_tar([("sources/test/rules.yar", b"tampered")]))
        result = self.analyze(b"text\n", "notes.txt")
        self.assertFalse(result["yara"]["enabled"])
        self.assertIn("hash mismatch", result["yara"]["error"])
        self.assertEqual(result["status"], "completed")
        self.assertNotIn("yara", result["nodes"][0]["analysis"])


if __name__ == "__main__":
    unittest.main()
