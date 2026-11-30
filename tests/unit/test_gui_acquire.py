"""The Acquire tab, end to end against the simulated emulator in fake_android.

Skipped where tkinter or a display is not available (for example on CI runners).
"""

import gc
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from corrobora_mobile.platforms.android import acquirer
from corrobora_mobile.platforms.android.adb import Adb
from tests.unit.fake_android import FakeAndroid
from tests.unit.test_gui_app import HAVE_DISPLAY

REPO = Path(__file__).resolve().parents[2]
ROOT = "/data/system/users"


@unittest.skipUnless(HAVE_DISPLAY, "tkinter with a display is not available")
class AcquireTabTests(unittest.TestCase):
    def setUp(self):
        import tkinter as tk

        from corrobora_mobile.gui import app
        self.fake = FakeAndroid()
        self.confirm_answers = []
        self.confirm_calls = []

        def confirm(title, message, **kw):
            self.confirm_calls.append((title, message, kw))
            return self.confirm_answers.pop(0) if self.confirm_answers else True

        self.patch = mock.patch.object(acquirer, "Adb",
                                       lambda p: Adb(p, runner=self.fake,
                                                     stream_runner=self.fake.stream))
        self.patch.start()
        self.window = tk.Tk()
        self.window.withdraw()
        self.app = app.App(self.window, adb_factory=lambda p: Adb(p, runner=self.fake),
                           acquire_options={"confirm_fn": confirm})
        self.tab = self.app.acquire_tab
        self.out = tempfile.mkdtemp()
        self.warnings = []
        self.app._warn = lambda *a, **k: self.warnings.append(a)

    def tearDown(self):
        self.patch.stop()
        try:
            self.window.destroy()
        except Exception:
            pass
        gc.collect()  # collect this window's tkinter objects on the main thread
        for p in Path(self.out).rglob("*"):
            p.chmod(0o700 if p.is_dir() else 0o600)

    def wait(self, timeout=20):
        deadline = time.monotonic() + timeout
        self.window.update()
        while self.app.busy and time.monotonic() < deadline:
            self.window.update()
            time.sleep(0.02)
        self.window.update()
        self.assertFalse(self.app.busy, "background task did not finish")

    def fill(self, *, tick=True):
        self.app.serial.set("emulator-5554")
        self.tab.path.set(ROOT)
        self.tab.output.set(self.out)
        self.tab.reference.set("OWNED-EMULATOR-001")
        for _, var in self.tab.modification_vars:
            var.set(tick)
        self.tab.research.set(tick)
        self.tab.unlocked.set(tick)

    def device_changed(self):
        return any(a[2:] in (["root"], ["unroot"]) for a in self.fake.calls) or \
            any(t.startswith(("mkdir", "rm -r")) for t in self.fake.texts)

    def log(self):
        return self.tab.log.get("1.0", "end")

    def test_full_acquisition_from_the_window(self):
        self.fill()
        self.tab.start()
        self.wait()
        outcome = self.tab.last_outcome
        self.assertEqual((outcome.code, outcome.outcome, outcome.completeness_status),
                         (0, "ACQUIRED", "COMPLETE"))
        self.assertEqual(self.tab.headline.get(), "ACQUIRED -- completeness COMPLETE (provisional)")
        self.assertEqual(self.tab.chain_head.get(), outcome.chain_head)
        log = self.log()
        for step in ("Detecting the device (read-only)", "Restarting adbd as root (DEVICE CHANGE)",
                     "Restarting adbd as non-root (DEVICE CHANGE)", "Sealing the evidence package",
                     "Class: PRIVILEGED_SELECTED_DIRECTORY", "Labeled RESEARCH"):
            self.assertIn(step, log)
        # device changes exactly as declared, and undone
        self.assertEqual([a[2] for a in self.fake.calls if a[2:] in (["root"], ["unroot"])],
                         ["root", "unroot"])
        self.assertEqual(self.fake.dirs, set())
        # the sealed package passes the standalone verifier with the shown chain head
        proc = subprocess.run([sys.executable, str(REPO / "tools" / "verify_package.py"),
                               str(outcome.package), "--chain-head", self.tab.chain_head.get()],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2 | 4, proc.stdout + proc.stderr)
        # the confirmation named the device, the folder and every declared modification
        (title, message, kw), = self.confirm_calls
        self.assertEqual(kw.get("default"), "no")
        self.assertIn("emulator-5554", message)
        self.assertIn(ROOT, message)
        for m in self.tab.record.device_modifications:
            self.assertIn(m, message)

    def test_incomplete_form_does_nothing(self):
        self.fill(tick=False)
        self.tab.start()
        self.wait()
        self.assertEqual(self.confirm_calls, [])
        self.assertFalse(self.device_changed())
        missing = self.tab.missing.get()
        for item in ("tick all 6 device modifications (6 not ticked)", "tick research mode",
                     "confirm the device is booted and unlocked"):
            self.assertIn(item, missing)

    def test_one_unticked_modification_blocks(self):
        self.fill()
        self.tab.modification_vars[2][1].set(False)
        self.tab.start()
        self.assertIn("(1 not ticked)", self.tab.missing.get())
        self.assertEqual(self.confirm_calls, [])

    def test_missing_output_folder_blocks(self):
        self.fill()
        self.tab.output.set(str(Path(self.out) / "does-not-exist"))
        self.tab.start()
        self.assertIn("choose an existing output folder", self.tab.missing.get())

    def test_answering_no_changes_nothing(self):
        self.fill()
        self.confirm_answers = [False]
        self.tab.start()
        self.wait()
        self.assertEqual(len(self.confirm_calls), 1)
        self.assertFalse(self.device_changed())
        self.assertEqual(list(Path(self.out).iterdir()), [])
        self.assertIn("cancelled; nothing was changed", self.app.status.get())

    def test_refusal_is_shown(self):
        self.fill()
        self.tab.path.set("/data/user")  # contains the /data/user/0 mount: refused
        self.tab.start()
        self.wait()
        self.assertEqual(self.tab.headline.get(), "REFUSED")
        self.assertIn("nothing changed on the device", self.log())
        self.assertFalse(self.device_changed())

    def test_window_refuses_to_close_while_acquiring(self):
        gate = threading.Event()

        def slow(request, progress=None):
            gate.wait(10)
            return acquirer.AcquireOutcome(3, "REFUSED", "REFUSED (test)")

        self.tab._acquire_fn = slow
        self.fill()
        self.tab.start()
        self.window.update()
        self.assertTrue(self.app.busy)
        self.app.close()
        self.assertEqual(len(self.warnings), 1)
        self.assertTrue(self.window.winfo_exists())
        gate.set()
        self.wait()
        self.app.close()  # now allowed
        self.assertEqual(len(self.warnings), 1)

    def test_progress_does_not_end_the_task(self):
        gate = threading.Event()

        def slow(request, progress=None):
            progress("step one")
            gate.wait(10)
            return acquirer.AcquireOutcome(3, "REFUSED", "REFUSED (test)")

        self.tab._acquire_fn = slow
        self.fill()
        self.tab.start()
        deadline = time.monotonic() + 5
        while "step one" not in self.log() and time.monotonic() < deadline:
            self.window.update()
            time.sleep(0.02)
        self.assertIn("step one", self.log())
        self.assertEqual(self.app.status.get(), "step one")
        self.assertTrue(self.app.busy)
        self.assertTrue(all(b.instate(["disabled"]) for b in self.app._buttons))
        gate.set()
        self.wait()
        self.assertEqual(self.tab.headline.get(), "REFUSED")

    def test_unexpected_error_is_shown_as_interrupted(self):
        def boom(request, progress=None):
            raise OSError("disk full")

        self.tab._acquire_fn = boom
        self.fill()
        self.tab.start()
        self.wait()
        self.assertEqual(self.tab.headline.get(), "INTERRUPTED")
        self.assertIn("disk full", self.log())
        self.assertIn("UNSEALED", self.log())

    def test_verify_this_package(self):
        self.tab.verify_result()
        self.assertIn("No sealed package", self.app.status.get())
        self.fill()
        self.tab.start()
        self.wait()
        self.tab.verify_result()
        self.wait()
        self.assertEqual(self.app.package.get(), str(self.tab.last_outcome.package))
        self.assertEqual(self.app.chain_head.get(), self.tab.last_outcome.chain_head)
        self.assertEqual(self.app.verdict.get(), "INTEGRITY PASS")


class AcquireFunctionTests(unittest.TestCase):
    """acquirer.acquire refuses to start without the research inputs (no display needed)."""

    def test_research_inputs_required(self):
        out = Path(tempfile.mkdtemp())
        for ref, mods in ((None, ("x",)), ("OWNED-1", ())):
            request = acquirer.AcquireRequest(
                adb_path="adb", serial="emulator-5554", path=ROOT, output=out, research=True,
                authorization_reference=ref, acknowledged_modifications=mods,
                confirm_unlocked=True)
            with self.subTest(ref=ref, mods=mods):
                outcome = acquirer.acquire(request)
                self.assertEqual((outcome.code, outcome.outcome), (2, "NOT_STARTED"))
                self.assertEqual(list(out.iterdir()), [])

    def test_cli_research_without_acknowledgement_does_not_start(self):
        import contextlib
        import io
        fake = FakeAndroid()
        out = Path(tempfile.mkdtemp())
        err = io.StringIO()
        with mock.patch.object(acquirer, "Adb",
                               lambda p: Adb(p, runner=fake, stream_runner=fake.stream)), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = acquirer.main(["--path", ROOT, "--output", str(out), "--confirm-unlocked",
                                  "--research", "--authorization-reference", "OWNED-1"])
        self.assertEqual(code, 2)
        self.assertIn("acknowledged device modifications", err.getvalue())
        self.assertEqual(list(out.iterdir()), [])
        self.assertEqual(fake.calls, [])

    def test_partial_acknowledgement_is_refused_and_recorded(self):
        fake = FakeAndroid()
        out = Path(tempfile.mkdtemp())
        record = acquirer.method_record()
        request = acquirer.AcquireRequest(
            adb_path="adb", serial="emulator-5554", path=ROOT, output=out, research=True,
            authorization_reference="OWNED-1",
            acknowledged_modifications=tuple(record.device_modifications[:-1]),
            confirm_unlocked=True)
        with mock.patch.object(acquirer, "Adb",
                               lambda p: Adb(p, runner=fake, stream_runner=fake.stream)):
            outcome = acquirer.acquire(request)
        self.assertEqual((outcome.code, outcome.outcome), (3, "REFUSED"))
        self.assertIn("acknowledgement does not match", outcome.message)
        self.assertFalse(any(a[2:] in (["root"], ["unroot"]) for a in fake.calls))
        for p in out.rglob("*"):
            p.chmod(0o700 if p.is_dir() else 0o600)


if __name__ == "__main__":
    unittest.main()
