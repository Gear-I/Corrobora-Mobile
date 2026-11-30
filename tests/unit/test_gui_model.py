"""The GUI's model layer: same results as the command line, and read-only."""

import ast
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from corrobora_mobile.evidence import EvidencePackage
from corrobora_mobile.gui import model
from corrobora_mobile.platforms.android import detection
from corrobora_mobile.platforms.android.adb import Adb
from tests.unit.test_adb_root_provider import SERIAL, FakeEmulator

GUI_DIR = Path(model.__file__).parent


def factory(fake):
    return lambda path: Adb(path, runner=fake)


def assert_read_only(test, fake):
    for args in fake.calls:
        cmd = args[2:] if args[:1] == ["-s"] else args
        test.assertTrue(cmd in (["version"], ["devices"]) or cmd[:2] == ["shell", "getprop"],
                        f"not a read-only adb call: {args}")


class DevicesTests(unittest.TestCase):
    def test_rows_and_read_only(self):
        fake = FakeEmulator()
        rows = model.devices("adb", adb_factory=factory(fake))
        self.assertEqual([(r.serial, r.state, r.build_type) for r in rows],
                         [(SERIAL, "device", "userdebug")])
        assert_read_only(self, fake)


class DetectTests(unittest.TestCase):
    def test_same_text_as_the_detect_command(self):
        fake = FakeEmulator()
        view = model.detect("adb", None, adb_factory=factory(fake))
        out = io.StringIO()
        original = detection.Adb
        detection.Adb = lambda path: Adb(path, runner=FakeEmulator())
        try:
            with contextlib.redirect_stdout(out):
                self.assertEqual(detection.main(["--adb", "adb"]), 0)
        finally:
            detection.Adb = original
        self.assertEqual("\n".join(view.lines()), out.getvalue().rstrip("\n"))
        assert_read_only(self, fake)

    def test_gate_decisions_present(self):
        view = model.detect("adb", SERIAL, adb_factory=factory(FakeEmulator()))
        text = "\n".join(view.lines())
        self.assertIn("gate (normal mode): REFUSED", text)
        self.assertIn("gate (research mode requested): ALLOWED", text)
        self.assertNotIn("raw_responses", text)


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        pkg = EvidencePackage.create(Path(self.tmp), "acq-1", chunk_size=1024 * 1024)
        pkg.write_artifact("plan/plan.json", b"{}", description="plan")
        self.fin = pkg.finalize({"purpose": "gui test"})

    def tearDown(self):
        for p in Path(self.tmp).rglob("*"):
            p.chmod(0o700 if p.is_dir() else 0o600)

    def test_pass(self):
        view = model.verify(self.fin.root, self.fin.chain_head)
        self.assertEqual(view.exit_code, 2 | 4)
        self.assertEqual(view.integrity, "PASS")
        self.assertEqual(view.flags, ("completeness", "validation"))
        self.assertIsNone(view.error)
        self.assertIn("INTEGRITY:     PASS", view.text)

    def test_wrong_chain_head_fails_integrity(self):
        view = model.verify(self.fin.root, "0" * 64)
        self.assertEqual(view.integrity, "FAIL")
        self.assertIn("integrity", view.flags)

    def test_not_a_package(self):
        view = model.verify(Path(self.tmp) / "absent")
        self.assertEqual(view.exit_code, 8)
        self.assertEqual(view.integrity, "NOT RUN")
        self.assertIn("not a directory", view.error)

    def test_missing_verifier(self):
        view = model.verify(self.fin.root, tool=Path(self.tmp) / "nope.py")
        self.assertEqual(view.exit_code, 8)
        self.assertIn("not found", view.error)


class AssetTests(unittest.TestCase):
    def test_logo_files_are_pngs_of_the_stated_size(self):
        import struct
        import tomllib
        for size in (96, 64, 32, 16):
            data = (GUI_DIR / "assets" / f"logo-{size}.png").read_bytes()
            with self.subTest(size=size):
                self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
                self.assertEqual(struct.unpack(">II", data[16:24]), (size, size))
        repo = GUI_DIR.parents[2]
        data = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(data["tool"]["setuptools"]["package-data"]["corrobora_mobile.gui"],
                         ["assets/*.png"])


class ReadOnlyGuardTests(unittest.TestCase):
    """Only gui/acquire.py may reach code that changes a device, and only through
    acquirer.acquire (the same function as `corrobora-mobile acquire`)."""

    ACQUIRER = "corrobora_mobile.platforms.android.acquirer"
    FORBIDDEN_MODULE_PARTS = ("providers", "commands")
    FORBIDDEN_NAMES = {"root", "unroot", "shell_command", "exec_out", "exec_out_stream",
                       "root_access", "AdbRootProvider", "TarAcquirer", "establish", "teardown"}

    def imports(self, path):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names, attrs = [], []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                names += [module] + [f"{module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Attribute):
                attrs.append(node.attr)
        return names, attrs

    def test_no_gui_file_touches_the_provider_or_shell_commands(self):
        files = sorted(GUI_DIR.glob("*.py"))
        self.assertGreaterEqual(len(files), 4)
        for path in files:
            names, attrs = self.imports(path)
            for name in names:
                with self.subTest(file=path.name, name=name):
                    self.assertFalse(any(part in self.FORBIDDEN_MODULE_PARTS
                                         for part in name.split(".")))
            for attr in attrs:
                with self.subTest(file=path.name, attr=attr):
                    self.assertNotIn(attr, self.FORBIDDEN_NAMES)

    def test_only_the_acquire_tab_imports_the_acquirer(self):
        for path in sorted(GUI_DIR.glob("*.py")):
            names, attrs = self.imports(path)
            uses = [n for n in names if "acquirer" in n.split(".")]
            with self.subTest(file=path.name):
                if path.name == "acquire.py":
                    self.assertEqual(sorted(set(uses)), [self.ACQUIRER])
                else:
                    self.assertEqual(uses, [])

    def test_acquire_tab_uses_only_the_shared_entry_points(self):
        tree = ast.parse((GUI_DIR / "acquire.py").read_text(encoding="utf-8"))
        used = {node.attr for node in ast.walk(tree)
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id == "acquirer"}
        self.assertEqual(used, {"acquire", "AcquireRequest", "AcquireOutcome", "method_record",
                                "METHOD_ID"})


if __name__ == "__main__":
    unittest.main()
