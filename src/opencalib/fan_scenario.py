"""Preview first-stage fan thresholds on the verified I444GI04 profile."""
from __future__ import annotations

import tkinter as tk
from dataclasses import dataclass
from tkinter import messagebox, simpledialog, ttk

from . import checksum, trust
from .core import Firmware

SCENARIO_ID = "i444gi04.first-stage-fan"
VERSION = 1
KEY = "Ind_Vent"


def check_available(firmware):
    thresholds = firmware.m74_thresholds()
    if firmware.sw_id != "I444GI04" or not thresholds or thresholds.software != "I444GI04":
        raise ValueError("Для сценария требуется проверенный код и идентификатор I444GI04.")
    param, values = firmware.read_param(KEY)
    if (param.trust not in (trust.CHECKED, trust.VERIFIED) or param.unit != "°C"
            or param.ordered_pairs != ((0, 1),) or tuple(values) != thresholds.fan
            or not isinstance(firmware._csum_params(), checksum.Params)):
        raise ValueError("Поля первой ступени или профиль КС не подтверждены.")
    return param, values, thresholds


@dataclass(frozen=True)
class FanPlan:
    firmware: Firmware
    source_sha: str
    values: tuple
    parameter_bytes: int
    checksum_bytes: int
    total_from_original: int | None
    summary: str

    def apply(self, firmware):
        if firmware is not self.firmware or firmware.sha256() != self.source_sha:
            raise ValueError("Образ изменился. Откройте предпросмотр ещё раз.")
        return firmware.set_param(KEY, self.values)


def preview(firmware, values, original=None):
    staged = firmware.copy()
    param, before, thresholds = check_available(staged)
    values = tuple(values)
    source_sha = staged.sha256()
    staged.set_param(KEY, values)
    after = param.read(staged.data)
    saved, _ = staged.prepare_save()
    allowed = {s.addr for s, value in zip(param.slots, values) if value is not None}
    checksum_positions = set(staged._csum_params().pos)
    if allowed & checksum_positions or len(saved.data) != len(firmware.data):
        raise ValueError("Несовместимые поля сценария и КС.")
    changed = {i for i, (old, new) in enumerate(zip(firmware.data, saved.data)) if old != new}
    if changed - allowed - checksum_positions or not saved.verify_checksum() or param.read(saved.data) != after:
        raise ValueError("Проверка будущих байтов или контрольной суммы не прошла.")
    fields = len(changed & allowed)
    csum = len(changed & checksum_positions)
    lines = ["Первая ступень вентилятора · I444GI04"]
    for slot, old, new in zip(param.slots, before, after):
        value = f"{old} → {new} °C" if old != new else f"{old} °C (без изменения)"
        lines.append(f"{slot.label.capitalize()} · {value}")
    lines.append(thresholds.fan_note(*after))
    lines.append(f"При сохранении относительно текущего образа: байтов параметра {fields}, байтов КС {csum}.")
    total = None
    if original is not None:
        if len(original) != len(saved.data):
            raise ValueError("Размер исходного файла отличается от рабочего образа.")
        total = sum(a != b for a, b in zip(original, saved.data))
        lines.append(f"Всего отличий от открытого файла: {total} байт.")
    lines.extend(param.outside_safe(values))
    return FanPlan(firmware, source_sha, values, fields, csum, total, "\n".join(lines))


class FanScenarioDialog(simpledialog.Dialog):
    def __init__(self, parent, firmware, original=None):
        self.firmware = firmware
        self.original = original
        self.param, self.current, self.thresholds = check_available(firmware)
        self.rows = []
        super().__init__(parent, title="Изменить пороги первой ступени")

    def body(self, master):
        ttk.Label(master, text="Что требуется изменить?").grid(row=0, columnspan=3, sticky="w")
        for row, (slot, old) in enumerate(zip(self.param.slots, self.current), 1):
            selected = tk.BooleanVar(master, False)
            text = tk.StringVar(master, str(old))
            entry = ttk.Entry(master, width=8, state="disabled", textvariable=text)
            entry.grid(row=row, column=1, padx=6)
            toggle = ttk.Checkbutton(master, text=slot.label.capitalize(), variable=selected,
                                     command=lambda flag=selected, field=entry:
                                     field.configure(state="normal" if flag.get() else "disabled"))
            toggle.grid(row=row, column=0, sticky="w")
            ttk.Label(master, text="°C").grid(row=row, column=2)
            self.rows.append((selected, text))
        ttk.Label(master, text=self.thresholds.fan_note(*self.current), wraplength=470,
                  justify="left").grid(row=3, columnspan=3, sticky="w", pady=8)

    def buttonbox(self):
        bar = ttk.Frame(self, padding=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="Предпросмотр", command=self.ok).pack(side="right")
        ttk.Button(bar, text="Отмена", command=self.cancel).pack(side="right", padx=8)
        self.bind("<Return>", self.ok)
        self.bind("<Escape>", self.cancel)

    def validate(self):
        try:
            values = []
            for slot, (selected, text) in zip(self.param.slots, self.rows):
                if not selected.get():
                    values.append(None)
                    continue
                try:
                    value = int(text.get())
                except ValueError:
                    raise ValueError(f"{slot.label.capitalize()} — введите целое число.") from None
                low, high = slot.limits()
                if not low <= value <= high:
                    raise ValueError(f"{slot.label.capitalize()} — допустимо {low}…{high} {self.param.unit}.")
                values.append(value)
            if all(v is None for v in values):
                raise ValueError("Выберите отключение, включение или оба порога.")
            plan = preview(self.firmware, values, self.original)
            if not messagebox.askokcancel("Предпросмотр", plan.summary + "\n\nПрименить к образу?",
                                          parent=self, default="cancel"):
                return False
            self.result = plan.apply(self.firmware)
            return True
        except ValueError as error:
            messagebox.showerror("Проверьте пороги", str(error), parent=self)
            return False
