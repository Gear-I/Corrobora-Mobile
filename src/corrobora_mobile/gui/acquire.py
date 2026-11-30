"""The Acquire tab (M1.13). THIS TAB CHANGES DEVICE STATE.

It is a form over ``acquirer.acquire``, the same function that
``corrobora-mobile acquire`` calls, so the window cannot take a different
path or skip a safeguard. It asks for everything the command line asks for:

* the device serial, the folder under /data, and an output folder;
* research mode for this run (the method is UNVERIFIED);
* an authorization reference (an ID, not personal data);
* a tick for every device modification the method declares;
* confirmation that the device is booted and unlocked;

and then a final yes/no confirmation that names the device changes, with
"No" as the default. The acquirer re-checks everything (gate, research
acknowledgement, unlock, scope) and records refusals in the package.

This is the only module of the GUI allowed to import the acquirer (see
tests/unit/test_gui_model.py). While an acquisition runs the window refuses
to close, so adbd is always returned to non-root by the acquirer itself.
"""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

from corrobora_mobile.platforms.android import acquirer

OUTCOME_COLOURS = {"COMPLETE": "#006400", "COMPLETE_WITH_CHANGES": "#8a4b00"}
RED = "#a00000"


def confirmation_text(request: acquirer.AcquireRequest, modifications: tuple[str, ...]) -> str:
    lines = [f"Device: {request.serial}", f"Folder: {request.path}", f"Output: {request.output}", "",
             "This will change the device:"]
    lines += [f"  - {m}" for m in modifications]
    lines += ["", "Only continue on a test device you own or are authorized to modify.",
              "Continue?"]
    return "\n".join(lines)


class AcquireTab:
    def __init__(self, app: Any, notebook: ttk.Notebook, *,
                 acquire_fn: Callable[..., acquirer.AcquireOutcome] = acquirer.acquire,
                 confirm_fn: Callable[..., bool] = messagebox.askyesno,
                 record: Any = None) -> None:
        self.app = app
        self._acquire_fn = acquire_fn
        self._confirm_fn = confirm_fn
        self.record = record if record is not None else acquirer.method_record()
        self.last_outcome: acquirer.AcquireOutcome | None = None

        outer = ttk.Frame(notebook)
        notebook.add(outer, text="Acquire")
        canvas = tk.Canvas(outer, highlightthickness=0)
        bar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        tab = ttk.Frame(canvas, padding=8)
        tab.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        window_id = canvas.create_window((0, 0), window=tab, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window_id, width=e.width))
        canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        status = self.record.validation_status.value
        ttk.Label(tab, foreground=RED, wraplength=820, font=("Segoe UI", 10, "bold"), text=(
            f"THIS TAB CHANGES DEVICE STATE. Method {acquirer.METHOD_ID} is {status}: it runs only "
            "in research mode, on a userdebug Android Emulator, and its results are labeled "
            "RESEARCH. Use it only on test devices you own or are authorized to modify.")).pack(
            anchor="w")

        form = ttk.Frame(tab)
        form.pack(fill="x", pady=(8, 0))
        form.columnconfigure(1, weight=1)
        self.path = tk.StringVar()
        self.output = tk.StringVar()
        self.reference = tk.StringVar()
        rows = (("Serial:", None), ("Folder on device:", self.path),
                ("Output folder:", self.output), ("Authorization reference:", self.reference))
        hints = ("from the Devices tab", "one folder under /data, e.g. /data/system/users",
                 "an existing folder on this computer",
                 "ID of your ownership or consent record (not personal data)")
        for i, ((label, var), hint) in enumerate(zip(rows, hints)):
            ttk.Label(form, text=label).grid(row=2 * i, column=0, sticky="w", pady=(4, 0))
            if var is None:
                self.serial_box = ttk.Combobox(form, textvariable=app.serial, width=28)
                self.serial_box.grid(row=0, column=1, sticky="w", padx=6, pady=(4, 0))
            else:
                ttk.Entry(form, textvariable=var).grid(row=2 * i, column=1, sticky="ew", padx=6,
                                                       pady=(4, 0))
            if var is self.output:
                app._button(form, "Browse...", self._browse_output).grid(row=2 * i, column=2,
                                                                          pady=(4, 0))
            ttk.Label(form, text=hint, foreground="#555555").grid(row=2 * i + 1, column=1,
                                                                   sticky="w", padx=6)

        ttk.Label(tab, text="Device modifications this method declares (tick each to acknowledge):",
                  font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 2))
        self.modification_vars: list[tuple[str, tk.BooleanVar]] = []
        for m in self.record.device_modifications:
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(tab, text=m, variable=var).pack(anchor="w", padx=12)
            self.modification_vars.append((m, var))
        self.research = tk.BooleanVar(value=False)
        self.unlocked = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab, variable=self.research, text=(
            f"Research mode for this run (required: the method is {status})")).pack(
            anchor="w", pady=(8, 0))
        ttk.Checkbutton(tab, variable=self.unlocked,
                        text="The device is booted and unlocked").pack(anchor="w")

        buttons = ttk.Frame(tab)
        buttons.pack(fill="x", pady=(10, 0))
        app._button(buttons, "Acquire...", self.start).pack(side="left")
        self.verify_button = app._button(buttons, "Verify this package", self.verify_result)
        self.verify_button.pack(side="left", padx=8)
        self.missing = tk.StringVar(value="")
        ttk.Label(tab, textvariable=self.missing, foreground=RED, wraplength=820).pack(
            anchor="w", pady=(6, 0))

        self.headline = tk.StringVar(value="")
        self.headline_label = ttk.Label(tab, textvariable=self.headline,
                                        font=("Segoe UI", 11, "bold"))
        self.headline_label.pack(anchor="w", pady=(6, 0))
        ttk.Label(tab, text="Chain head (record it):").pack(anchor="w")
        self.chain_head = tk.StringVar(value="")
        ttk.Entry(tab, textvariable=self.chain_head, state="readonly").pack(fill="x")
        self.log = tk.Text(tab, height=12, wrap="word", font=("Consolas", 10), state="disabled")
        self.log.pack(fill="both", expand=True, pady=(6, 0))

    # -- form ----------------------------------------------------------------------------

    def acknowledged(self) -> tuple[str, ...]:
        return tuple(m for m, var in self.modification_vars if var.get())

    def missing_items(self) -> list[str]:
        out = []
        if not self.app.serial.get().strip():
            out.append("choose a device serial")
        if not self.path.get().strip():
            out.append("enter the folder on the device")
        folder = self.output.get().strip()
        if not folder or not Path(folder).is_dir():
            out.append("choose an existing output folder")
        if not self.reference.get().strip():
            out.append("enter an authorization reference")
        unticked = len(self.modification_vars) - len(self.acknowledged())
        if unticked:
            out.append(f"tick all {len(self.modification_vars)} device modifications "
                       f"({unticked} not ticked)")
        if not self.research.get():
            out.append("tick research mode")
        if not self.unlocked.get():
            out.append("confirm the device is booted and unlocked")
        return out

    def request(self) -> acquirer.AcquireRequest:
        return acquirer.AcquireRequest(
            adb_path=self.app.adb_path.get(), serial=self.app.serial.get().strip(),
            path=self.path.get().strip(), output=Path(self.output.get().strip()),
            research=self.research.get(), authorization_reference=self.reference.get().strip(),
            acknowledged_modifications=self.acknowledged(), confirm_unlocked=self.unlocked.get())

    def _browse_output(self) -> None:
        path = filedialog.askdirectory(title="Choose an output folder", mustexist=True)
        if path:
            self.output.set(path)

    # -- run -----------------------------------------------------------------------------

    def start(self) -> None:
        if self.app.busy:
            return
        missing = self.missing_items()
        if missing:
            self.missing.set("Before acquiring: " + "; ".join(missing) + ".")
            return
        self.missing.set("")
        request = self.request()
        if not self._confirm_fn("Confirm device changes",
                                confirmation_text(request, request.acknowledged_modifications),
                                icon="warning", default="no"):
            self.app.status.set("Acquisition cancelled; nothing was changed.")
            return
        self.last_outcome = None
        self.headline.set("")
        self.chain_head.set("")
        self._set_log("")
        report = self.app.report  # thread-safe: hands messages to the Tk thread
        acquire_fn = self._acquire_fn
        self.app._run("Acquiring (CHANGES DEVICE STATE)...",
                      lambda: acquire_fn(request, progress=lambda m: report(m, self._append)),
                      self._show, failed=self._show_failure)

    def _show(self, outcome: acquirer.AcquireOutcome) -> None:
        self.last_outcome = outcome
        status = outcome.completeness_status
        if outcome.outcome == "ACQUIRED":
            self.headline.set(f"ACQUIRED -- completeness {status} (provisional)")
            self.headline_label.configure(foreground=OUTCOME_COLOURS.get(status, RED))
        else:
            self.headline.set(outcome.outcome)
            self.headline_label.configure(foreground=RED)
        self.chain_head.set(outcome.chain_head or "")
        lines = [outcome.message]
        if outcome.acquisition_class:
            lines.append(f"Class: {outcome.acquisition_class}")
        lines += [f"  {line}" for line in outcome.failed_checks]
        if outcome.sidecar_removed is False:
            lines.append("WARNING: the sidecar folder under /data/local/tmp may still exist on "
                         "the device.")
        if outcome.package:
            lines += ["", f"Saved: {outcome.package}"]
        if outcome.research_label:
            lines.append("Labeled RESEARCH. This does not validate the method.")
        self._append("\n".join(["", *lines]))
        self.app.status.set(f"Acquisition finished: {outcome.outcome}.")

    def _show_failure(self, exc: BaseException) -> None:
        self.headline.set("INTERRUPTED")
        self.headline_label.configure(foreground=RED)
        self._append(f"\nThe acquisition stopped with an error: {exc}\n"
                     "Release of root was attempted. If a package folder was created it is left "
                     "UNSEALED, and the verifier reports it as INTERRUPTED.")
        self.app.status.set(f"Acquisition stopped: {exc}")

    def verify_result(self) -> None:
        outcome = self.last_outcome
        if outcome is None or outcome.package is None:
            self.app.status.set("No sealed package from this window to verify yet.")
            return
        self.app.package.set(str(outcome.package))
        self.app.chain_head.set(outcome.chain_head or "")
        self.app.tabs.select(2)
        self.app.run_verify()

    def _append(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _set_log(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.insert("1.0", text)
        self.log.configure(state="disabled")
