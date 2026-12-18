"""Интерфейс Tk.

Правки применяются через core.Firmware. Сравнение снимков и предпросмотр
сохранения используют общие с CLI модули compare и save_preview.

Уровень доверия показывается цветом и пометкой у каждой позиции. Правка
непроверенного требует снятия галочки-предохранителя -- экранный аналог
--force в CLI.
"""

from __future__ import annotations

import hashlib
import os
import re
import tkinter as tk
from dataclasses import dataclass
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter import font as tkfont

from . import (
    __version__,
    capabilities,
    checksum,
    core,
    dtc,
    fan_scenario,
    m74,
    maps,
    markup,
    save_preview,
    trust,
)
from .compare import compare
from .compare_gui import MapChanges
from .curve import CurveWindow
from .handover import Handover

# Цвет по уровню доверия. Подобраны так, чтобы читаться и на светлой, и на
# тёмной теме системы: насыщенность важнее оттенка.
TRUST_COLOR = {
    trust.VERIFIED: "#1a7f37",
    trust.CHECKED: "#0969da",
    trust.UNVERIFIED: "#9a6700",
    trust.EXPERIMENTAL: "#bc4c00",
    trust.UNKNOWN: "#cf222e",
}


def _mark(level: str) -> str:
    return f"{trust.MARK.get(level, '?')} {trust.LABEL.get(level, level)}"


def _range_text(prm) -> str:
    if prm.safe:
        lo, hi = prm.safe
        return f"Ориентир редактора: {lo}–{hi} {prm.unit}"
    lo, hi = prm.limits
    return f"Пределы поля: {lo}–{hi} {prm.unit}. Рекомендаций по настройке нет."


class ParameterDialog(simpledialog.Dialog):
    """Все связанные пороги проходят проверку и применяются вместе."""

    def __init__(self, app, prm, current):
        self.app = app
        self.prm = prm
        self.current = current
        self.fields = []
        self.thresholds = app.fw.m74_thresholds()
        self.draft = []
        super().__init__(app, title=prm.title)

    def body(self, master):
        for col, title in enumerate(("Порог", "В образе", "Новое значение")):
            ttk.Label(master, text=title).grid(row=0, column=col, sticky="w", padx=8)
        for row, (slot, value) in enumerate(zip(self.prm.slots, self.current), 1):
            ttk.Label(master, text=slot.label).grid(row=row, column=0, sticky="w", padx=8)
            ttk.Label(master, text=str(value)).grid(row=row, column=1, sticky="w", padx=8)
            text = tk.StringVar(master=master, value=str(value))
            self.draft.append(text)
            field = ttk.Entry(master, width=12, textvariable=text)
            field.grid(row=row, column=2, padx=8, pady=4, sticky="ew")
            self.fields.append(field)
            ttk.Label(master, text=self.prm.unit).grid(row=row, column=3, sticky="w")
        ttk.Label(master, text=_range_text(self.prm) + "\n" + self.prm.note,
                  wraplength=500, justify="left").grid(
                      row=len(self.fields) + 1, columnspan=4, sticky="w", padx=8, pady=6)
        if self.thresholds and self.thresholds.detail(self.prm.key, self.current):
            self.preview = ttk.Label(master, wraplength=500, justify="left")
            self.preview.grid(row=len(self.fields) + 2, columnspan=4, sticky="w", padx=8)
            self._preview()
            for text in self.draft:
                text.trace_add("write", self._preview)
        self.fields[0].selection_range(0, "end")
        return self.fields[0]

    def _preview(self, *_):
        low, high = self.prm.limits
        try:
            values = [int(text.get()) for text in self.draft]
            if not all(low <= value <= high for value in values):
                raise ValueError
        except ValueError:
            self.preview.config(text="Для расчёта введите оба порога в пределах поля.")
            return
        self.preview.config(text=self.thresholds.detail(self.prm.key, values))

    def buttonbox(self):
        bar = ttk.Frame(self, padding=8)
        bar.pack(fill="x")
        ttk.Button(bar, text="Применить к образу", command=self.ok).pack(side="right")
        ttk.Button(bar, text="Отмена", command=self.cancel).pack(side="right", padx=8)
        self.bind("<Return>", self.ok)
        self.bind("<Escape>", self.cancel)

    def validate(self):
        values = []
        for slot, field, old in zip(self.prm.slots, self.fields, self.current):
            try:
                new = int(field.get())
            except ValueError:
                messagebox.showerror("Значение", f"{slot.label} — введите целое число.", parent=self)
                self.initial_focus = field
                return False
            low, high = slot.limits()
            if not low <= new <= high:
                messagebox.showerror("Значение", f"{slot.label} — поле вмещает значения "
                                     f"от {low} до {high} {self.prm.unit}.", parent=self)
                self.initial_focus = field
                return False
            values.append(new if new != old else None)
        warn = self.prm.outside_safe(values)
        if warn and not messagebox.askyesno("Вне рекомендуемого диапазона",
                "\n".join(warn) + "\n\nВсё равно применить к образу?", parent=self):
            return False
        if all(value is None for value in values):
            return True
        if not self.app._drop_pending():
            return False
        try:
            self.result = self.app.fw.set_param(self.prm.key, values)
        except ValueError as error:
            messagebox.showerror("Проверьте значения", str(error), parent=self)
            return False
        return True


@dataclass
class Change:
    title: str
    reverse: list[core.Edit]
    log_start: int
    operation: str


class MapDetails(tk.Toplevel):
    def __init__(self, parent, m, catalog, navigate):
        super().__init__(parent)
        self.title(f"Адреса и связи · {m.id}")
        self.bind("<Escape>", lambda _: self.destroy())
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=m.title, font="TkHeadingFont", wraplength=710).pack(anchor="w")
        axes = ", ".join(f"{ax.name.upper()} 0x{ax.addr:05X}" for ax in (m.x, m.y) if ax)
        details = (f"Данные {m.id} · {m.kind} {'×'.join(map(str, m.shape))} {m.dtype} · Оси {axes}\n"
                   f"Дескрипторы {m.descriptor_label}\nИнтерполятор {m.interp_label}\n"
                   f"Вызовы {', '.join(m.callers)}")
        ttk.Label(body, text=details, wraplength=710, justify="left").pack(anchor="w", pady=6)
        bar = ttk.Frame(body)
        bar.pack(side="bottom", fill="x", pady=(8, 0))
        ttk.Button(bar, text="Закрыть", command=self.destroy).pack(side="right")
        links = list(catalog.related(m))
        # Keep the nearest peer first when several groups use different axes.
        links.sort(key=lambda pair: not any(pair[0] in peers for peers in m.shared.values()))
        if not links:
            ttk.Label(body, text="В открытом каталоге связанных карт нет.").pack(anchor="w")
            return
        ttk.Label(body, text="Связанные карты по каталогу", font="TkHeadingFont").pack(anchor="w")
        area = ttk.Frame(body)
        area.pack(fill="both", expand=True, pady=4)
        tree = ttk.Treeview(area, name="links", columns=("id", "title", "reason"),
                            show="headings", selectmode="browse", height=min(9, len(links)))
        for key, label, width in (("id", "Адрес", 85), ("title", "Карта", 330), ("reason", "Связь", 315)):
            tree.heading(key, text=label)
            tree.column(key, width=width, minwidth=width, stretch=key != "id")
        vs = ttk.Scrollbar(area, orient="vertical", command=tree.yview)
        hs = ttk.Scrollbar(area, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        vs.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        for other, reason in links:
            label = other.title if other.name else f"{other.kind} · назначение не установлено"
            tree.insert("", "end", iid=other.id, values=(other.id, label, reason))
        tree.selection_set(links[0][0].id)
        tree.focus(links[0][0].id)

        def follow(_event=None):
            if tree.selection():
                navigate(tree.selection()[0])

        tree.bind("<Return>", follow)
        tree.bind("<Double-1>", lambda e: follow() if tree.identify_row(e.y) else None)
        ttk.Button(bar, name="follow", text="Перейти к карте", command=follow).pack(side="left")
        ttk.Label(bar, text="Если карта скрыта фильтром, поиск и фильтр сбросятся.").pack(side="left", padx=8)


class App(ttk.Frame):
    def __init__(self, master: tk.Tk):
        super().__init__(master, padding=8)
        self.master.title(f"opencalib {__version__}")
        self.grid(sticky="nsew")
        master.columnconfigure(0, weight=1)
        master.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        self.fw: core.Firmware | None = None
        # Редактор карт: выбранная карта переживает перерисовку вкладок.
        self._map_sel: str | None = None
        self._ed: dict | None = None
        self.path: str | None = None
        self.dirty = False
        self._history: list[Change] = []
        self._handover: Handover | None = None
        self._saved = self._previous = b""
        self._log_start = 0

        self._build_head()
        self._build_tabs()
        self._build_status()
        self.safety.trace_add("write", self._update_summary)
        self.master.protocol("WM_DELETE_WINDOW", self._close)
        self._refresh()

    # ---------- каркас ----------

    def _build_head(self):
        bar = ttk.Frame(self)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        ttk.Button(bar, text="Открыть прошивку…", command=self.open_file).pack(side="left")
        self.btn_save = ttk.Button(bar, text="Сохранить как…", command=self.save_as,
                                   state="disabled")
        self.btn_save.pack(side="left", padx=(6, 0))
        self.btn_compare = ttk.Button(bar, text="Сравнить с файлом…", command=self.compare_file,
                                      state="disabled")
        self.btn_compare.pack(side="left", padx=(6, 0))
        self.safety = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="Блокировать непроверенные правки",
                        variable=self.safety).pack(side="right")

        self.info = ttk.LabelFrame(self, text="Образ", padding=6)
        self.info.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        self.lbl_info = ttk.Label(self.info, text="файл не открыт", justify="left", wraplength=940)
        self.lbl_info.pack(anchor="w")

    def _build_tabs(self):
        self.nb = ttk.Notebook(self)
        self.nb.grid(row=2, column=0, sticky="nsew")
        self.tab_func = ttk.Frame(self.nb, padding=8)
        self.tab_par = ttk.Frame(self.nb, padding=8)
        self.tab_dtc = ttk.Frame(self.nb, padding=8)
        self.tab_raw = ttk.Frame(self.nb, padding=8)
        self.tab_map = ttk.Frame(self.nb, padding=8)
        self.tab_changes = ttk.Frame(self.nb, padding=8)
        self.tab_summary = ttk.Frame(self.nb, padding=12)
        self.nb.add(self.tab_summary, text="Сводка")
        self.nb.add(self.tab_func, text="Функции")
        self.nb.add(self.tab_par, text="Параметры")
        self.nb.add(self.tab_map, text="Карты")
        self.nb.add(self.tab_dtc, text="Мониторы ошибок")
        self.nb.add(self.tab_raw, text="Правка по адресу")
        self.nb.add(self.tab_changes, text="Изменения")
        self.nb.bind("<<NotebookTabChanged>>", self._review_changes)

    def _build_status(self):
        self.status = ttk.Label(self, text="", anchor="w", wraplength=920)
        self.status.grid(row=3, column=0, sticky="ew", pady=(6, 0))

    def _say(self, text: str):
        self.status.config(text=text)

    # ---------- файл ----------

    def _confirm_discard_image(self, action: str) -> bool:
        if not self.dirty and not self._has_draft():
            return True
        return messagebox.askyesno(action, "В текущем образе есть несохранённые изменения. "
                                   f"Отбросить их и {action.lower()}?")

    def _close(self):
        if self._confirm_discard_image("Закрыть окно"):
            self.master.destroy()

    def open_file(self):
        p = filedialog.askopenfilename(
            title="Открыть прошивку",
            filetypes=[("Образы прошивок", "*.bin"), ("Все файлы", "*.*")],
        )
        if not p:
            return
        try:
            opened = core.Firmware.load(p)
        except (OSError, ValueError) as e:
            messagebox.showerror("Не удалось открыть", str(e))
            return
        if not self._confirm_discard_image("Открыть другой образ"):
            return
        self.fw = opened
        self.safety.set(True)
        self.path = p
        self._map_sel = None
        self._refresh(opening=True)
        self._say(f"Открыт файл {p}")

    def compare_file(self):
        if self.fw is None:
            return
        path = filedialog.askopenfilename(
            title="Выберите файл Б для сравнения с открытым файлом А",
            filetypes=[("Образы прошивок", "*.bin"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        # Снимок должен совпадать с SHA-256 на вкладке «Изменения», даже если
        # файл на диске уже заменили или в памяти набрана новая карта.
        source = self._saved
        try:
            second = core.Firmware.load(path)
            report = compare(core.Firmware(source, self.path), second)
            pair = Handover(source, bytes(second.data), (self.path, path))
        except (OSError, ValueError) as error:
            messagebox.showerror("Не удалось сравнить файлы", str(error))
            return
        win = tk.Toplevel(self)
        win.title("Сравнение файлов · А → Б")
        win.bind("<Escape>", lambda _: win.destroy())
        win.minsize(560, 330)
        note = "А — снимок при открытии или сохранении. Б — выбранный файл с диска."
        if self.dirty or self._has_draft():
            note += " Несохранённые правки и черновик не входят в сравнение."
        ttk.Label(win, text=note, wraplength=540, justify="left").pack(anchor="w", padx=12, pady=8)
        bar = ttk.Frame(win)
        bar.pack(side="bottom", fill="x", padx=8, pady=6)
        ttk.Button(bar, text="Закрыть", command=win.destroy).pack(side="right")
        ttk.Button(bar, name="export_report", text="Отчёт…",
                   command=lambda: self._export_report(pair, win)).pack(side="right", padx=5)
        body = tk.Text(win, wrap="word", width=94, height=27, font="TkDefaultFont",
                       padx=12, pady=6, spacing3=4)
        scroll = ttk.Scrollbar(win, orient="vertical", command=body.yview)
        body.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        body.pack(fill="both", expand=True)
        body.tag_configure("heading", font="TkHeadingFont", spacing1=8, spacing3=6)

        detail = None

        def inspect(key, part=None):
            nonlocal detail
            if not detail or not detail.winfo_exists():
                detail = MapChanges(win, report, lambda key, change: self._open_compared_cell(source, key, change))
            detail.show(key, part)

        if report.maps:
            ttk.Button(bar, text="Изменённые ячейки…",
                       command=lambda: inspect(next(iter(report.maps)))).pack(side="left")

        def lines():
            for title, rows in report.sections(None):
                yield title, "heading"
                for i, row in enumerate(rows):
                    link = report.links.get((title, i))
                    tag = ""
                    if link:
                        tag = f"{link[0]}_{link[1]}"
                        body.tag_configure(tag, underline=True)
                        body.tag_bind(tag, "<Button-1>", lambda _, ref=link: inspect(*ref))
                        body.tag_bind(tag, "<Enter>", lambda _: body.configure(cursor="hand2"))
                        body.tag_bind(tag, "<Leave>", lambda _: body.configure(cursor=""))
                    yield row, tag

        # При разном коде программы могут различаться десятки тысяч участков.
        # Не блокируем окно вставкой всего списка в Tk за один вызов.
        remaining = lines()
        pending = next(remaining)

        def show_more():
            nonlocal pending
            body.configure(state="normal")
            for _ in range(100):
                line, tag = pending
                body.insert("end", line + "\n", tag)
                pending = next(remaining, None)
                if pending is None:
                    more.destroy()
                    break
            body.configure(state="disabled")

        more = ttk.Button(bar, text="Показать ещё строки", command=show_more)
        more.pack(side="left")
        show_more()

    def _export_report(self, pair, parent):
        path = filedialog.asksaveasfilename(
            parent=parent, title="Сохранить отчёт без путей к образам", defaultextension=".txt",
            initialfile="opencalib-report.txt", filetypes=[("Текст UTF-8", "*.txt")])
        if not path:
            return
        try:
            # Окно сравнения может остаться открытым после смены прошивки.
            pair.export(path, protected=(self.path,) if self.path else ())
        except (OSError, ValueError, checksum.UnsupportedECU) as error:
            title = "Копия проверена, отчёт не сохранён" if pair.expected_sha256 else "Отчёт не сохранён"
            messagebox.showerror(title, str(error), parent=parent)
            return
        messagebox.showinfo("Отчёт сохранён", path, parent=parent)

    def save_as(self):
        if not self.fw or self.btn_save.instate(["disabled"]):
            return
        if self._has_draft() and not self._valid_draft():
            return
        base = os.path.splitext(os.path.basename(self.path or "образ"))[0]
        p = filedialog.asksaveasfilename(
            title="Сохранить прошивку",
            defaultextension=".bin",
            initialfile=f"{base}_edit.bin",
            filetypes=[("Образы прошивок", "*.bin")],
        )
        if not p:
            return
        try:
            save_preview.check_copy(self.path, p, self._saved)
            working = self.fw.copy()
            draft = self._has_draft()
            if draft:
                notes = self._apply_draft(working)
                if notes is None:
                    return
            preview = save_preview.prepare(working, self._saved, protected=self.safety.get())
            action = "Применить черновик карты и сохранить копию?" if draft else "Сохранить копию?"
            if not messagebox.askyesno("Проверка перед сохранением",
                                       f"{p}\n\n{preview.text}\n\n{action}"):
                return
            save_preview.check_copy(self.path, p, self._saved)
            if draft:
                self.fw.data[:] = working.data
                self.fw.log.extend(working.log)
                self._finish_draft(notes)
            before_save = len(self.fw.log)
            res = self.fw.save(p, expected=preview.data)
        except checksum.UnsupportedECU as e:
            messagebox.showerror(
                "Контрольная сумма",
                f"{e}\n\nФайл не записан: для этого профиля сохранение недоступно.",
            )
            return
        except (OSError, ValueError) as e:
            messagebox.showerror("Ошибка записи", str(e))
            return
        try:
            saved = core.Firmware.load(p)
            if saved.data != preview.data or not saved.verify_checksum():
                raise ValueError("Содержимое файла или КС не совпадает с предпросмотром.")
        except (OSError, ValueError, checksum.UnsupportedECU) as e:
            # The on-disk copy is uncertain. Keep undo relative to the old
            # baseline, without the checksum changes introduced by save().
            self.fw.data[:] = working.data
            del self.fw.log[before_save:]
            messagebox.showerror("Копия записана, сверка не прошла", f"{p}\n{e}")
            return
        self._handover = Handover(self._saved, preview.data, (self.path, p),
                                  tuple(step.operation for step in self._history), res["sha256"])
        self.path = p
        self.fw = saved
        self._reset_history()
        self._refresh()
        notice = m74.size_notice(self.fw.data)
        messagebox.showinfo(
            "Копия сохранена и проверена",
            f"{p}\n{notice}\nКС пересчитана: {res['checksum']}\nSHA-256\n{res['sha256'].upper()}\n"
            "На вкладке «Изменения» можно скопировать SHA-256 и сохранить отчёт об этой копии.",
        )
        self._say(f"сохранено: {p}")

    def _reset_history(self):
        self._history.clear()
        self._saved = self._previous = bytes(self.fw.data)
        self._log_start = len(self.fw.log)
        self.dirty = False

    def _touch(self, what: str, operation="Ручная правка"):
        # Record only bytes actually changed, including shared axes. One successful
        # engine operation is one undo step, even when it edits many fields.
        reverse = [core.Edit(i, new, old) for i, (old, new) in
                   enumerate(zip(self._previous, self.fw.data)) if old != new]
        if reverse:
            self._history.append(Change(what, reverse, self._log_start, operation))
        self._previous = bytes(self.fw.data)
        self._log_start = len(self.fw.log)
        self.dirty = self._previous != self._saved
        self._say(what.splitlines()[0] if reverse else "Значения в образе не изменились.")

    def _undo(self):
        if not self._history or self._has_draft():
            return
        step = self._history[-1]
        try:
            self.fw.apply(step.reverse)
        except core.ApplyError as error:
            self._show_mismatches(error.mismatches)
            return
        self._history.pop()
        del self.fw.log[step.log_start:]
        self._log_start = step.log_start
        self._previous = bytes(self.fw.data)
        self.dirty = self._previous != self._saved
        self._refresh()
        self._say(f"Отменено: {step.title.splitlines()[0]}")

    def _review_changes(self, _event=None):
        if self.nb.select() == str(self.tab_summary) and self.fw is not None:
            self._show_summary_draft()
        if self.fw is None or self.nb.select() != str(self.tab_changes):
            return
        tab = self.tab_changes
        for child in tab.winfo_children():
            child.destroy()
        changed = sorted({e.addr for step in self._history for e in step.reverse
                          if self.fw.data[e.addr] != self._saved[e.addr]})
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text=f"Операций: {len(self._history)}   ·   "
                  f"Отличий образа в памяти от файла в байтах: {len(changed)}").pack(side="left")
        if self._has_draft():
            ttk.Button(bar, text="К черновику карты",
                       command=lambda: self.nb.select(self.tab_map)).pack(side="right")
        elif self._history:
            ttk.Button(bar, text="Отменить последнюю операцию", command=self._undo).pack(side="right")

        if self._handover is not None:
            row = ttk.Frame(tab)
            row.pack(fill="x", pady=(0, 5))
            ttk.Button(row, name="export_report", text="Отчёт о сохранении…",
                       command=lambda: self._export_report(self._handover, self.master)).pack(side="left")
            ttk.Label(row, text="Только последняя проверенная копия. Более поздние правки не входят.").pack(
                side="left", padx=8)

        # Отпечаток при открытии или сохранении, даже если в памяти уже есть правки.
        digest = hashlib.sha256(self._saved).hexdigest().upper()

        def copy_digest():
            self.clipboard_clear()
            self.clipboard_append(digest)
            self._say("Скопирован SHA-256 файла при открытии или сохранении. "
                      "Несохранённые изменения в него не входят.")

        footer = ttk.Frame(tab)
        footer.pack(side="bottom", fill="x", pady=(6, 0))
        ttk.Button(footer, text="Копировать SHA-256 файла", command=copy_digest).pack(side="left")
        ttk.Label(footer, text=digest, font="TkFixedFont").pack(side="left", padx=8)
        review = tk.Text(tab, wrap="word", padx=10, pady=8, height=12, width=70, font="TkDefaultFont")
        scroll = ttk.Scrollbar(tab, orient="vertical", command=review.yview)
        review.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        review.pack(fill="both", expand=True)
        review.tag_configure("heading", font="TkHeadingFont", spacing1=6, spacing3=4)
        review.tag_configure("value", font="TkFixedFont")
        if self._has_draft():
            ed = self._ed
            review.insert("end", f"Черновик карты {ed['map'].id} · ещё не применён\n", "heading")
            for part, label in (("data", "Ячейка"), ("x", "Ось X"), ("y", "Ось Y")):
                for i, value in sorted(ed["pending"][part].items()):
                    pos = str(i)
                    if part == "data" and ed["map"].kind == "2D":
                        row, col = divmod(i, ed["map"].cols)
                        pos = f"{row},{col}"
                    review.insert("end", f"{label} [{pos}]   {ed['shown'][part][i]} → {value}\n", "value")
            if ed["invalid"]:
                review.insert("end", f"Исправьте значения в карте. Ошибок: {len(ed['invalid'])}.\n")
        if self._history:
            review.insert("end", "Применённые операции · последние сверху\n", "heading")
            for step in reversed(self._history):
                review.insert("end", step.title + "\n")
            if changed:
                review.insert("end", "Итог по адресам · файл → образ в памяти (HEX)\n", "heading")
                for addr in changed:
                    review.insert("end", f"0x{addr:05X}   {self._saved[addr]:02X} → "
                                  f"{self.fw.data[addr]:02X}\n", "value")
            else:
                review.insert("end", "Применённые правки вернули исходные значения.\n")
        elif not self._has_draft():
            review.insert("end", "Изменений с момента открытия или сохранения файла нет.")
        review.configure(state="disabled")

    def _guard(self, level: str) -> bool:
        """True, если правку на этом уровне доверия делать можно."""
        if not trust.needs_confirm(level) or not self.safety.get():
            return True
        messagebox.showwarning(
            "Правка заблокирована",
            f"{_mark(level)}\n\n{trust.DESCRIPTION.get(level, '')}\n\n"
            "Вверху окна включена защита «Блокировать непроверенные правки».",
        )
        return False

    # ---------- перерисовка ----------

    def _open_compared_cell(self, source, key, change):
        if self.fw is None or self._saved != source or self.fw.data != source:
            messagebox.showinfo("Переход к карте", "Текущий образ отличается от файла А этого отчёта. "
                                "Откройте исходный файл А или создайте новое сравнение после сохранения.")
            return
        same_map = self._ed is not None and self._ed["map"].id == key
        try:
            m = self._ed["map"] if same_map else self.fw.find_map(key)
        except KeyError:
            m = None
        if m is None or not self._navigate_map:
            messagebox.showinfo("Переход к карте", "Карта из отчёта недоступна в редакторе этого образа.")
            return
        if change.part == "data":
            start, width, count = m.data, m.width, m.size
        else:
            axis = m.axis(change.part)
            start, width, count = (axis.addr, axis.width, axis.n) if axis else (0, 0, 0)
        if not 0 <= change.index < count or start + change.index * width != change.address:
            messagebox.showinfo("Переход к карте", "Адрес позиции отчёта не совпадает с разметкой редактора.")
            return
        if not same_map and not self._navigate_map(key):
            return
        self._reveal_cell(change.part, change.index)

    def _reveal_cell(self, part, index, *, focus=True):
        entry = self._ed["entries"][part][index][0]
        cv = self._ed["canvas"]
        root = self.winfo_toplevel()
        if focus:
            root.deiconify()
            self.nb.select(self.tab_map)
            root.lift()
        # The wrapped hint takes space away from the canvas, especially on laptops.
        self._select_cell(part, index)
        root.update_idletasks()
        # Grid widgets are children of a frame anchored at the canvas origin.
        for start, size, offset, span, total, scroll in (
            (entry.winfo_x(), entry.winfo_width(), cv.canvasx(0), cv.winfo_width(),
             entry.master.winfo_width(), cv.xview_moveto),
            (entry.winfo_y(), entry.winfo_height(), cv.canvasy(0), cv.winfo_height(),
             entry.master.winfo_height(), cv.yview_moveto),
        ):
            if start < offset or start + size > offset + span:
                scroll((start + (size - span) / 2) / max(total, 1))
        if focus:
            entry.focus_force()

    def _refresh(self, opening=False):
        if opening:
            self._handover = None
        if self.fw is not None and (opening or not self._saved):
            self._reset_history()
        self._refresh_head()
        self._ed = None
        self._navigate_map = None
        for tab in (self.tab_func, self.tab_par, self.tab_dtc, self.tab_raw, self.tab_map):
            for w in tab.winfo_children():
                w.destroy()
        if self.fw is None:
            for tab in self.nb.tabs():
                self.nb.tab(tab, state="disabled")
            self._say("Выберите «Открыть прошивку…» и укажите файл .bin.")
            return
        for tab in self.nb.tabs():
            self.nb.tab(tab, state="normal")
        self._fill_functions()
        self._fill_dtc()
        self._fill_raw()
        self._navigate_map = self._fill_maps()
        self._fill_params(self._navigate_map)
        self._review_changes()
        if opening or not self.nb.select():
            self.nb.select(self.tab_summary)

    def _update_summary(self, *_):
        if self.fw is None:
            return
        self._refresh_head()

    def _refresh_head(self):
        self.btn_save.config(state="disabled")
        self.btn_compare.config(state="normal" if self.fw is not None else "disabled")
        if self.fw is None:
            self.lbl_info.config(text="Редактор работает с файлами прошивок. Правки попадают в файл "
                                      "только после «Сохранить как…».")
            return
        sw = self.fw.sw_id
        entry = markup.get(sw or "") or {}
        lines = [
            f"{os.path.basename(self.path or '')}   {len(self.fw)} байт"
            + ("   (есть несохранённые правки)" if self.dirty else ""),
        ]
        if sw:
            t = entry.get("trust", {})
            lvl = trust.CHECKED if t.get("checked") else trust.UNVERIFIED
            if entry:
                status = "частично сверено" if t.get("partial") else _mark(lvl)
                lines.append(f"ПО {sw}   ЭБУ {entry.get('type') or '?'}   Разметка: {status}")
            else:
                lines.append(f"ПО: {sw}; разметка недоступна")
            if t.get("partial") or t.get("checksum") == "mismatch" or (t.get("identity") or {}).get("matched") is False:
                lines.append(markup.trust_description(entry))
        elif thresholds := self.fw.m74_thresholds():
            mode = ("Доступна правка основных порогов оборотов и вентилятора"
                    if self.fw.params() else "Пороги доступны только для просмотра")
            lines.append(f"М74 · ID в образе {thresholds.software} · {mode}")
        elif (cat := self.fw.map_catalog()) and cat.meta.get("notice"):
            lines.append(cat.meta["notice"])
        else:
            lines.append("ЭБУ не опознан: разметка недоступна")
        state = capabilities.inspect(self.fw, protected=self.safety.get())
        lines.append(state.checksum_text)
        if state.can_save:
            self.btn_save.config(state="normal")
        else:
            lines[-1] += " · Сохранение недоступно"
        self._fill_summary(state)
        edit = "доступны" if state.can_edit else "закрыты"
        save = "доступно" if state.can_save else "закрыто"
        lines.append(f"Просмотр и сравнение доступны · Правки {edit} · Сохранение {save} · Подробнее на вкладке «Сводка»")
        if notice := m74.size_notice(self.fw.data):
            lines.append(notice)
        self.lbl_info.config(text="\n".join(lines))

    def _fill_summary(self, state):
        for widget in self.tab_summary.winfo_children():
            widget.destroy()
        ttk.Label(self.tab_summary, text="Возможности текущего образа", font="TkHeadingFont").pack(anchor="w")
        for line in state.lines:
            ttk.Label(self.tab_summary, text=line, wraplength=840, justify="left").pack(anchor="w", pady=7)
        def action_row(label):
            row = ttk.Frame(self.tab_summary)
            ttk.Label(row, text=label, width=18, font="TkHeadingFont").pack(side="left")
            return row

        def action(row, name, title, command):
            ttk.Button(row, name=name, text=title, command=command).pack(side="left", padx=(0, 4))

        review = action_row("Проверка")
        review.pack(anchor="w", pady=3)
        action(review, "compare_file", "Сравнить с файлом…", self.compare_file)
        if state.can_save:
            action(review, "preview_save", "Проверить изменения при сохранении…", self._show_save_preview)
        action(review, "review_changes", "Снимок и изменения", lambda: self.nb.select(self.tab_changes))

        tasks = action_row("Задачи")
        if state.can_save and self.fw.sw_id == "I444GI04":
            try:
                fan_scenario.check_available(self.fw)
            except (KeyError, ValueError, checksum.UnsupportedECU) as error:
                ttk.Label(self.tab_summary, text=f"Сценарий вентилятора недоступен. {error}",
                          wraplength=840).pack(anchor="w")
            else:
                action(tasks, "fan_scenario", "Изменить пороги первой ступени вентилятора…",
                       self._run_fan_scenario)
        rpm = m74.rpm_inspection(self.fw.data)
        if rpm:
            action(tasks, "rpm_inspection", "Разобрать пороги оборотов…", self._show_rpm_inspection)
        if len(tasks.winfo_children()) > 1:
            tasks.pack(anchor="w", pady=3)

        manual = action_row("Работа вручную")
        def go(name, title, tab):
            action(manual, name, title, lambda: self.nb.select(tab))

        try:
            params = self.fw.params()
        except ValueError:
            params = []
        has_params = bool(rpm)
        if not has_params:
            for param in params:
                try:
                    param.read(self.fw.data)
                except ValueError:
                    continue
                has_params = True
                break
        if has_params:
            go("manual_params", "Параметры", self.tab_par)
        if state.map_count:
            go("manual_maps", "Карты", self.tab_map)
        if self.fw.available():
            go("manual_functions", "Наборы", self.tab_func)
        try:
            _, monitors = self.fw.monitors()
        except ValueError:
            monitors = []
        if monitors:
            go("manual_monitors", "Мониторы", self.tab_dtc)
        if any(g["values"] for g in self.fw.raw_groups().values()):
            go("manual_raw", "По адресу", self.tab_raw)
        elif len(self.fw):
            action(manual, "inspect_byte", "Посмотреть байт", lambda: self.nb.select(self.tab_raw))
        if len(manual.winfo_children()) > 1:
            manual.pack(anchor="w", pady=3)

        self.summary_draft = ttk.Frame(self.tab_summary)
        ttk.Label(self.summary_draft, text="Черновик карты ещё не вошёл в образ и сводку.").pack(side="left")
        action(self.summary_draft, "back_to_draft", "К черновику карты", lambda: self.nb.select(self.tab_map))
        self._show_summary_draft()

    def _show_summary_draft(self):
        if self._has_draft():
            self.summary_draft.pack(anchor="w", pady=3)
        else:
            self.summary_draft.pack_forget()

    def _show_save_preview(self):
        working = self.fw.copy()
        protected = self.safety.get()
        draft_text = ""
        try:
            if self._has_draft():
                ed = self._ed
                m = ed["map"]
                if ed["invalid"]:
                    part, index = min(ed["invalid"])
                    lo, hi = self._limits(part)
                    raise ValueError(f"Черновик {m.id}, поле {part.upper()} № {index + 1}: "
                                     f"нужно целое от {lo} до {hi}.")
                if protected and maps.needs_confirm(m):
                    raise ValueError(f"Черновик {m.id} закрыт защитой доверия к назначению.")
                changes, expected = self._map_inputs()
                working.set_map(m, changes, expected)
                byte_count = sum(a != b for a, b in zip(self.fw.data, working.data))
                parts = {"data": "ячеек", "x": "узлов X", "y": "узлов Y"}
                fields = ", ".join(f"{parts[p]}: {len(values)}" for p, values in changes.items() if values)
                draft_text = (f"В расчёт включён черновик {m.id} ({fields}). "
                              f"Отличий от образа в памяти до пересчёта КС: {byte_count} байт.\n\n")
            preview = save_preview.prepare(working, self._saved, protected=protected, detailed=True)
        except (ValueError, core.ApplyError, checksum.UnsupportedECU) as error:
            messagebox.showerror("Предпросмотр сохранения недоступен", str(error), parent=self.master)
            return
        self._show_text_report("save_report", "Предпросмотр сохранения", draft_text + preview.text)

    def _show_rpm_inspection(self):
        report = m74.rpm_inspection(self.fw.data)
        if report is None:
            messagebox.showinfo("Пороги оборотов", "Для текущего файла профиль М74 не подтверждён.",
                                parent=self.master)
            return
        self._show_text_report("rpm_report", "Пороги оборотов", report)

    def _show_text_report(self, name, title, report):
        win = tk.Toplevel(self.master, name=name)
        win.title(f"{title} · {os.path.basename(self.path or '')}")
        win.geometry("590x400")
        win.transient(self.master)
        win.grab_set()
        footer = ttk.Frame(win)
        footer.pack(side="bottom", fill="x", padx=8, pady=6)
        ttk.Button(footer, text="Закрыть", command=win.destroy).pack(side="right")
        scroll = ttk.Scrollbar(win)
        scroll.pack(side="right", fill="y")
        body = tk.Text(win, wrap="word", font="TkDefaultFont", padx=10, pady=8, spacing3=3,
                       yscrollcommand=scroll.set)
        scroll.configure(command=body.yview)
        body.insert("1.0", report)
        body.configure(state="disabled")
        body.pack(fill="both", expand=True)
        win.bind("<Escape>", lambda _: win.destroy())
        return win, footer

    def _run_fan_scenario(self):
        if self._has_draft():
            commit = messagebox.askyesnocancel(
                "Черновик карты", "Сначала применить черновик карты к образу?\n"
                "«Нет» отбросит черновик. «Отмена» вернёт к редактору без изменений.", default="cancel")
            if commit is None:
                return
            if commit:
                if not self._map_commit():
                    return
            else:
                self._refresh()
        try:
            changes = fan_scenario.FanScenarioDialog(self, self.fw, self._saved).result
        except (KeyError, ValueError, checksum.UnsupportedECU) as error:
            messagebox.showerror("Сценарий недоступен", str(error))
            return
        if changes:
            self._touch("Сценарий · Первая ступень вентилятора\n" + "\n".join(changes),
                        f"Сценарий · Первая ступень вентилятора · {fan_scenario.SCENARIO_ID} v{fan_scenario.VERSION}")
            self._refresh()
            self.nb.select(self.tab_changes)
        elif changes == []:
            self._say("Пороги уже имеют указанные значения. Изменений нет.")

    # ---------- вкладки ----------

    def _fill_functions(self):
        av = self.fw.available()
        if not av:
            ttk.Label(self.tab_func, text="Для этого образа нет наборов правок.").pack(anchor="w")
            return
        ttk.Label(self.tab_func, text="Кнопка применяет набор правок к открытому образу. "
                  "Чтобы записать изменения в файл, нажмите «Сохранить как…».").pack(anchor="w", pady=(0, 8))
        functions = markup.functions(self.fw.sw_id)
        for key, f in av.items():
            row = ttk.Frame(self.tab_func)
            row.pack(fill="x", pady=3)
            entry = functions[key]
            lvl = entry.get("trust", trust.UNVERIFIED)
            ttk.Label(row, text=f["title"], width=39).pack(side="left")
            ttk.Label(row, text=f"Правок: {f['edits']}", width=12).pack(side="left")
            tk.Label(row, text=_mark(lvl), fg=TRUST_COLOR.get(lvl, "black")).pack(
                side="left", padx=(0, 8)
            )
            if f.get("error"):
                ttk.Label(self.tab_func, text=f"Набор недоступен. {f['error']}",
                          wraplength=840).pack(anchor="w", padx=8)
                continue
            try:
                edits = self.fw.plan(key)
                mismatches = self.fw.check(edits)
            except (KeyError, ValueError) as error:
                ttk.Label(self.tab_func, text=str(error), wraplength=840).pack(anchor="w")
                continue
            if mismatches and all(self.fw.data[e.addr] == e.value for e in edits):
                ttk.Label(row, text="Все значения набора уже в образе").pack(side="right")
            elif mismatches:
                ttk.Button(row, text=f"Расхождения ({len(mismatches)})…",
                           command=lambda bad=mismatches: self._show_mismatches(bad)).pack(side="right")
            else:
                ttk.Button(row, text="Отключить в образе", state=self.btn_save.cget("state"),
                           command=lambda k=key, l=lvl: self._do_disable(k, l)).pack(side="right")
            if entry.get("note"):
                ttk.Label(self.tab_func, text=entry["note"], wraplength=750).pack(
                    anchor="w", padx=8, pady=(0, 4))

    def _show_mismatches(self, bad):
        messagebox.showerror("Набор недоступен",
                             f"Расхождений с ожидаемыми байтами: {len(bad)}. "
                             "Возможно, образ уже изменён.\n\n"
                             + "\n".join(str(m) for m in bad[:6]))

    def _do_disable(self, key: str, level: str):
        if not self._guard(level):
            return
        try:
            edits = self.fw.plan(key)
            bad = self.fw.check(edits)
            if bad:
                self._show_mismatches(bad)
                return
            if not self._drop_pending():
                return
            n = self.fw.apply(edits)
        except (KeyError, ValueError, core.ApplyError) as e:
            messagebox.showerror("Ошибка", str(e))
            return
        self._touch(f"Набор отключения «{self.fw.available()[key]['title']}» · Изменено байт: {n}",
                    f"Набор правок · {key}")
        self._refresh()

    def _fill_params(self, navigate=None):
        try:
            ps = self.fw.params()
        except ValueError as error:
            ttk.Label(self.tab_par, text=f"Параметры недоступны: {error}",
                      wraplength=700).pack(anchor="w")
            return
        thresholds = self.fw.m74_thresholds()
        if not ps and checksum.is_prototype(self.fw.data):
            def show_curve(key):
                navigate(key)
                self.nb.select(self.tab_map)

            for title, summary, key, name, caption in (
                ("Обороты двигателя", m74.prototype_rpm_summary, "0x8B4CA", "limit_curve",
                 "Открыть кривую ограничения оборотов"),
                ("Вентилятор и температура ОЖ", m74.prototype_fan_summary, "0x86F90", "sensor_curve",
                 "Открыть характеристику датчика ОЖ"),
            ):
                box = ttk.LabelFrame(self.tab_par, text=f"{title} · только просмотр", padding=8)
                box.pack(fill="x", pady=6)
                ttk.Label(box, text=summary(self.fw.data), wraplength=800, justify="left").pack(anchor="w")
                if navigate:
                    ttk.Button(box, name=name, text=caption,
                               command=lambda k=key: show_curve(k)).pack(anchor="w", pady=(6, 0))
            return
        if not ps and thresholds:
            _, reason = m74.check_scalar_profile(self.fw.data)
            ttk.Label(self.tab_par, text=f"Пороги доступны только для просмотра. {reason}",
                      wraplength=850).pack(anchor="w", pady=6)
            for key, title in (("Ind_FuelOff", "Обороты двигателя"), ("Ind_Vent", "Охлаждение")):
                box = ttk.LabelFrame(self.tab_par, text=title, padding=8)
                box.pack(fill="x", pady=6)
                ttk.Label(box, text=thresholds.summary(key), wraplength=850, justify="left").pack(anchor="w")
            return
        if not ps:
            ttk.Label(self.tab_par, text="Параметров для этого ЭБУ нет").pack(anchor="w")
            return
        for prm in ps:
            box = ttk.LabelFrame(self.tab_par, text=prm.title, padding=6)
            box.pack(fill="x", pady=4)
            lvl = prm.trust or trust.UNVERIFIED
            box.columnconfigure(1, weight=1)
            tk.Label(box, text=_mark(lvl), fg=TRUST_COLOR.get(lvl, "black")).grid(
                row=0, column=0, sticky="w")
            ttk.Label(box, text=_range_text(prm)).grid(row=0, column=1, sticky="w", padx=16)
            try:
                vals = prm.read(bytes(self.fw.data))
            except ValueError as error:
                tk.Label(box, text=f"Недоступно: {error}", fg=TRUST_COLOR[trust.UNKNOWN]).grid(
                    row=1, column=0, columnspan=3, sticky="w")
                continue
            for i, (slot, val) in enumerate(zip(prm.slots, vals), start=1):
                ttk.Label(box, text=slot.label).grid(row=i, column=0, sticky="w")
                ttk.Label(box, text=f"{val} {prm.unit}", font="TkHeadingFont").grid(
                    row=i, column=1, sticky="w", padx=16)
            ttk.Button(box, text="Изменить…", command=lambda p=prm: self._do_param(p),
                       state=self.btn_save.cget("state")).grid(row=0, column=2, rowspan=2)
            note = thresholds.detail(prm.key, vals) if thresholds else ""
            if prm.key == "Ind_FuelOff" and note:
                note = prm.note + "\n" + note
            if note or prm.note:
                ttk.Label(box, text=note or prm.note, wraplength=850, justify="left").grid(
                    row=len(vals) + 1, column=0, columnspan=3, sticky="w", pady=(5, 0))

    def _do_param(self, prm):
        if not self._guard(prm.trust or trust.UNVERIFIED):
            return
        try:
            current = prm.read(bytes(self.fw.data))
        except ValueError as error:
            messagebox.showerror("Параметр недоступен", str(error))
            return
        changes = ParameterDialog(self, prm, current).result
        if changes:
            self._touch("\n".join(changes), f"Параметр · {prm.key}")
            if len(changes) > 1:
                self._say(f"{prm.title} · Изменено порогов: {len(changes)}. Подробности во вкладке «Изменения».")
            self._refresh()

    def _fill_dtc(self):
        try:
            lay, mons = self.fw.monitors()
        except ValueError as error:
            ttk.Label(self.tab_dtc, text=str(error), wraplength=840).pack(anchor="w")
            return
        if not lay:
            ttk.Label(self.tab_dtc, text="Раскладка мониторов не найдена").pack(anchor="w")
            return
        head = ttk.Frame(self.tab_dtc)
        head.pack(fill="x")
        tk.Label(head, text=_mark(lay.trust), fg=TRUST_COLOR.get(lay.trust, "black")).pack(
            side="left"
        )
        off = sum(1 for m in mons if not m.enabled)
        ttk.Label(head, text=f"   Отключено {off} из {len(mons)}. "
                  "Изменение затрагивает все коды выбранной строки.").pack(side="left")

        wrap = ttk.Frame(self.tab_dtc)
        wrap.pack(fill="both", expand=True, pady=(6, 0))
        cols = ("idx", "addr", "state", "codes")
        tree = ttk.Treeview(wrap, columns=cols, show="headings", height=16, selectmode="browse")
        for c, t, w in (("idx", "№", 50), ("addr", "адрес", 90),
                        ("state", "состояние", 90), ("codes", "коды", 320)):
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w")
        for m in mons:
            tree.insert("", "end", iid=str(m.index), values=(
                m.index, f"0x{m.addr:05X}",
                "включён" if m.enabled else "ОТКЛЮЧЁН",
                ", ".join(m.names),
            ))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(self.tab_dtc)
        bar.pack(fill="x", pady=(6, 0))
        ttk.Button(bar, text="Отключить выбранный",
                   state=self.btn_save.cget("state"),
                   command=lambda: self._do_monitor(tree, lay, False)).pack(side="left")
        ttk.Button(bar, text="Включить выбранный",
                   state=self.btn_save.cget("state"),
                   command=lambda: self._do_monitor(tree, lay, True)).pack(side="left", padx=6)

    def _do_monitor(self, tree, lay, enable: bool):
        sel = tree.selection()
        if not sel:
            self._say("выберите монитор в списке")
            return
        if not self._guard(lay.trust):
            return
        _, mons = self.fw.monitors()
        target = next((m for m in mons if str(m.index) == sel[0]), None)
        if not target or target.enabled == enable:
            self._say("Монитор уже в выбранном состоянии.")
            return
        if len(dtc.by_code(bytes(self.fw.data), lay, target.names[0])) != 1:
            messagebox.showwarning("Несколько мониторов",
                                   "Этот код встречается в нескольких строках. "
                                   "Одну строку через этот код изменить нельзя.")
            return
        if enable and not messagebox.askyesno(
                "Включение монитора",
                f"Исходный класс обработки неизвестен. Редактор предлагает типовое "
                f"значение {self.fw.default_monitor_value()}. "
                f"Применить его для {', '.join(target.names)}?"):
            return
        try:
            if not self._drop_pending():
                return
            changed = self.fw.set_monitor(target.names[0], enable)
        except KeyError as e:
            messagebox.showerror("Ошибка", str(e))
            return
        if not changed:
            self._say("состояние уже такое")
            return
        self._touch("\n".join(
            f"Монитор {', '.join(m.names)} · Класс {o} → {n}" for m, o, n in changed
        ), "Класс монитора диагностики")
        self._refresh()

    def _fill_raw(self):
        groups = self.fw.raw_groups()
        view_only = not any(g["values"] for g in groups.values())
        if view_only:
            ttk.Label(self.tab_raw, text="Доступных адресов в экспертных группах нет. "
                      "Введите смещение для просмотра байта и его привязок.").pack(anchor="w")
        tk.Label(
            self.tab_raw,
            text=f"{_mark(trust.UNKNOWN)} — {trust.DESCRIPTION[trust.UNKNOWN]}",
            fg=TRUST_COLOR[trust.UNKNOWN],
            justify="left",
        ).pack(anchor="w", pady=(0, 6))

        wrap = ttk.Frame(self.tab_raw)
        if groups:
            wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrap, columns=("group", "addr", "val"),
                            show="headings", height=15, selectmode="browse")
        for c, t, w in (("group", "группа", 220), ("addr", "адрес", 100),
                        ("val", "значение", 90)):
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w")
        for g in groups.values():
            for a, v in g["values"]:
                tree.insert("", "end", values=(g["title"], f"0x{a:05X}", f"{v:02X}"))
            for a in g.get("unavailable", []):
                tree.insert("", "end", values=(g["title"], hex(a), "вне образа"))
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        bar = ttk.Frame(self.tab_raw)
        bar.pack(fill="x", pady=(6, 0))
        variables = {}
        for key, title, width in (("addr", "Смещение (hex)", 12), ("expect", "Ожидаемый байт (hex)", 5),
                                  ("value", "Замена (hex)", 5)):
            ttk.Label(bar, text=title).pack(side="left", padx=(5, 0))
            variables[key] = tk.StringVar()
            state = "disabled" if view_only and key != "addr" else "normal"
            ttk.Entry(bar, name=key, state=state, textvariable=variables[key], width=width).pack(
                side="left", padx=3)
        live = ttk.Label(self.tab_raw)
        live.pack(anchor="w", pady=4)

        def address_changed(*_):
            addr = maps.file_offset(variables["addr"].get().strip())
            variables["expect"].set("")
            variables["value"].set("")
            if addr is None or not 0 <= addr < len(self.fw):
                live.configure(text="Выберите строку или введите файловое смещение в пределах образа.")
            else:
                hint = "Только просмотр" if view_only else "Для просмотра оставьте замену пустой"
                live.configure(text=f"Смещение 0x{addr:05X} · В образе {self.fw.data[addr]:02X} · "
                               f"В открытом файле {self._saved[addr]:02X} · {hint}")

        def select(_event):
            if tree.selection():
                _, addr, value = tree.item(tree.selection()[0], "values")
                variables["addr"].set(addr)
                if re.fullmatch(r"[0-9a-fA-F]{2}", value):
                    variables["expect"].set(value)

        variables["addr"].trace_add("write", address_changed)
        address_changed()
        tree.bind("<<TreeviewSelect>>", select)
        preview = ttk.Button(bar, name="raw_preview", text="Проверить адрес…",
                             command=lambda: self._preview_raw(variables))
        preview.pack(side="left", padx=6)

        def action_changed(*_):
            preview.configure(text="Предпросмотр…" if variables["value"].get().strip() else "Проверить адрес…")

        variables["value"].trace_add("write", action_changed)

    def _preview_raw(self, variables):
        addr = maps.file_offset(variables["addr"].get().strip())
        if addr is None:
            messagebox.showerror("Смещение", "Введите файловое смещение из 1–8 hex-цифр.", parent=self.master)
            return
        if not variables["value"].get().strip():
            try:
                lines = self.fw.inspect_raw(addr, original=self._saved)
            except ValueError as error:
                messagebox.showerror("Смещение", str(error), parent=self.master)
                return
            self._show_text_report("raw_report", "Байт и его привязки", "\n\n".join(lines))
            return
        values = []
        for field, title in (("expect", "Ожидаемый байт"), ("value", "Замена")):
            raw = variables[field].get().strip()
            if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,2}", raw):
                messagebox.showerror(title, "Введите байт в hex от 00 до FF.", parent=self.master)
                return
            values.append(int(raw, 16))
        expect, value = values
        try:
            plan = self.fw.preview_raw(addr, value, expect, original=self._saved)
        except (ValueError, core.ApplyError) as error:
            messagebox.showerror("Предпросмотр адреса", str(error), parent=self.master)
            return
        lines = list(plan.lines)
        blockers = list(plan.blockers)
        if not self._raw_group_contains(addr):
            blockers.append("В GUI применяются только байты из размеченных экспертных групп. Здесь доступен просмотр.")
        if self.btn_save.instate(["disabled"]):
            blockers.append("Для текущего образа сохранение недоступно.")
        if self.safety.get():
            blockers.append("Включена защита от непроверенных правок.")
        for reason in blockers:
            if reason not in lines:
                lines.append(reason)
        if plan.current == plan.value:
            lines.append("Текущий байт уже равен замене.")
        win, footer = self._show_text_report("raw_report", "Предпросмотр байта", "\n\n".join(lines))
        ttk.Button(footer, name="apply_raw", text=f"Применить {plan.current:02X} → {plan.value:02X} к образу",
                   state="disabled" if blockers or plan.current == plan.value else "normal",
                   command=lambda: self._apply_raw(plan, win)).pack(side="right", padx=6)

    def _raw_group_contains(self, addr):
        return any(a == addr for group in self.fw.raw_groups().values() for a, _ in group["values"])

    def _apply_raw(self, plan, win):
        if not self._guard(trust.UNKNOWN):
            return
        if self.btn_save.instate(["disabled"]) or not self._raw_group_contains(plan.addr):
            messagebox.showerror("Правка недоступна", "Профиль файла или экспертная группа не допускает запись.",
                                 parent=win)
            return
        if not self._drop_pending():
            return
        try:
            old = plan.apply(self.fw)
        except (ValueError, core.ApplyError) as error:
            messagebox.showerror("Байт не изменён", str(error), parent=win)
            return
        win.destroy()
        self._touch(f"0x{plan.addr:05X}: {old:02X} -> {plan.value:02X}", "Ручная правка по адресу")
        self._refresh()

    # ---------- карты ----------

    def _fill_maps(self):
        cat = self.fw.map_catalog()
        if not cat:
            ttk.Label(self.tab_map, text=self.fw.map_notice(), wraplength=700).pack(anchor="w")
            return
        data = bytes(self.fw.data)
        bad = [p for m in cat.maps for p in m.read_problems(data)]
        if bad:
            ttk.Label(self.tab_map, text="Просмотр таблиц закрыт: "
                      + "; ".join(dict.fromkeys(bad)), wraplength=700).pack(anchor="w")
            return
        if cat.meta.get("read_only") and cat.meta.get("factory_only"):
            ttk.Label(self.tab_map, text=f"{cat.sw_id} · Только просмотр заводских таблиц. "
                      "После изменения файла они будут недоступны.").pack(anchor="w")
        if cat.factory_only_missing:
            ttk.Label(self.tab_map, text=f"Дополнительные заводские карты ({cat.factory_only_missing}) "
                      "доступны в точном заводском образе.").pack(anchor="w")
        if self._map_sel and not cat.find(self._map_sel):
            self._map_sel = None
        pw = ttk.PanedWindow(self.tab_map, orient="horizontal")
        pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw)
        right = ttk.Frame(pw, padding=(8, 0, 0, 0))
        pw.add(left, weight=0)
        pw.add(right, weight=1)

        query = tk.StringVar()
        search = ttk.Frame(left)
        search.pack(fill="x", pady=(0, 4))
        ttk.Label(search, text="Название, код, @адрес или @начало-конец").pack(side="left")
        search_box = ttk.Entry(search, name="map_search", textvariable=query, width=13)
        search_box.pack(side="left", fill="x", expand=True, padx=(6, 0))
        flt = tk.StringVar(value="все")
        top = ttk.Frame(left)
        top.pack(fill="x")
        ttk.Label(top, text="Показать").pack(side="left")
        filters = ["все", "2D", "1D", "с названием", "отличаются от стока"]
        groups = sorted({m.group for m in cat.maps if m.group})
        if any(not m.name for m in cat.maps):
            filters.insert(4, "без названия")
        filters.extend(groups)
        matches_i444 = any(m.factory_match for m in cat.maps)
        if matches_i444:
            filters.append("как в I444GI04")
        if any(m.traced_role for m in cat.maps):
            filters.append("роль по коду")
        if any(m.y and m.x.unit == "об/мин" for m in cat.maps):
            filters.append("обороты по строкам")
        if any(m.y and m.y.unit == "об/мин" for m in cat.maps):
            filters.append("обороты по столбцам")
        if any(m.coolant_x or m.coolant_y or m.coolant_output for m in cat.maps):
            filters.append("температура ОЖ")
        if any(m.intake_x or m.intake_y or m.unit == "впуск °C+40" for m in cat.maps):
            filters.append("температура впуска")
        if any(m.pid04_x or m.pid04_y for m in cat.maps):
            filters.append("нагрузка PID 04")
        if any(m.pid10_x or m.pid10_y for m in cat.maps):
            filters.append("расход воздуха PID 10")
        if any(m.throttle_x or m.throttle_y for m in cat.maps):
            filters.append("дроссель")
        if any(m.kind == "2D" and m.dtype in ("s8", "s16") for m in cat.maps):
            filters.append("знаковые 2D")
        cb = ttk.Combobox(top, textvariable=flt, state="readonly", width=20, values=filters)
        cb.pack(side="left", padx=4)
        count = ttk.Label(left)
        count.pack(anchor="w", pady=(4, 0))

        wrap = ttk.Frame(left, width=385, height=140)
        wrap.pack(fill="both", expand=True, pady=(4, 0))
        # A long title must scroll inside the list, without widening the initial pane.
        wrap.pack_propagate(False)
        tree = ttk.Treeview(wrap, columns=("id", "shape", "diff", "name", "hit"),
                            displaycolumns=("id", "shape", "diff", "name"),
                            show="headings", selectmode="browse")
        for c, t, w in (("id", "Адрес", 84), ("shape", "Размер", 76),
                        ("diff", "Отличий", 78), ("name", "Назначение", 132)):
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor="w", stretch=(c == "name"))
        tree.heading("hit", text="Полей · первое")
        tree.column("hit", width=165, stretch=False)
        if matches_i444:
            tree.heading("name", text="Роль / как в I444GI04")
        tree.tag_configure("closed", foreground="#646b73")
        tree.tag_configure("changed", foreground=TRUST_COLOR[trust.CHECKED])
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        horizontal = ttk.Scrollbar(wrap, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=sb.set, xscrollcommand=horizontal.set)
        horizontal.pack(side="bottom", fill="x")
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        # Cell and axis comparisons belong to this firmware snapshot. Typing in
        # the search box only filters the rows already checked against it.
        rows = {}
        for m in cat.maps:
            diff = m.diff_stock(data)
            if self.btn_save.instate(["disabled"]) or m.read_only or m.problems(data, cat.dpp):
                tags = ("closed",)
            elif diff:
                tags = ("changed",)
            else:
                tags = ()
            name = f"{trust.MARK.get(m.purpose_trust, '?')} {m.title}" if m.name else "Не установлено"
            if matches_i444:
                name = " · ".join(filter(None, (m.title if m.name else "Не установлено", m.factory_match)))
            rows[m.id] = (m.id, "×".join(map(str, m.shape)), diff, name), tags

        cell_font = tkfont.Font(root=tree, font=ttk.Style(tree).lookup("Treeview", "font") or "TkDefaultFont")
        for index, column in enumerate(("id", "shape", "diff", "name")):
            labels = {str(values[index]) for values, _ in rows.values()}
            content_width = max((cell_font.measure(label) for label in labels), default=0)
            width = max(tree.column(column, "width"), content_width + 16)
            tree.column(column, minwidth=width, width=width)

        if any("closed" in tags for _, tags in rows.values()):
            cb.configure(values=[*filters, "только просмотр"])

        search_hits = {}
        range_hits = {}
        position_bar = ttk.Frame(left)
        marked_fields = []

        def search_maps(text):
            nonlocal search_hits
            range_hits.clear()
            if text.startswith("@") and "-" in text:
                span = maps.file_span(text)
                search_hits = {}
                if span and span[1] < len(data):
                    for m in cat.maps:
                        hit = m.range_hit(*span)
                        if hit:
                            range_hits[m.id] = hit
                            search_hits[m.id] = [hit[1][:2]]
            else:
                search_hits = maps.search_maps(cat.maps, text) if text else {}

        def field_label(m, part, i):
            if part == "data" and m.y:
                r, c = divmod(i, m.cols)
                return f"Ячейка {r + 1}, {c + 1}"
            if part == "data":
                return f"Ячейка {i + 1}"
            return f"Ось {part.upper()} · {i + 1}"

        def position_buttons(key=None):
            for entry in marked_fields:
                if entry.winfo_exists():
                    entry.configure(relief="flat")
            marked_fields.clear()
            for child in position_bar.winfo_children():
                child.destroy()
            if not search_hits.get(key):
                position_bar.pack_forget()
                return
            position_bar.pack(fill="x", before=wrap)
            caption = f"Полей: {range_hits[key][0]} · первое:" if key in range_hits else "Перейти:"
            ttk.Label(position_bar, text=caption).pack(side="left")
            m = cat.find(key)
            for part, i in search_hits[key]:
                label = field_label(m, part, i)
                ttk.Button(position_bar, name="to_" + part, text=label,
                           command=lambda p=part, n=i: self._reveal_cell(p, n)).pack(side="left")

            ed = self._ed
            if query.get().strip().startswith("@") and ed and ed["map"].id == key:
                fields = search_hits[key]
                for part, i in fields:
                    entry = ed["entries"][part][i][0]
                    entry.configure(relief="solid")
                    marked_fields.append(entry)
                selection = ed.get("selection")
                target = selection if selection in fields else fields[0]
                self._reveal_cell(*target, focus=False)

        def matches(m, f, text):
            if f in ("2D", "1D") and m.kind != f:
                return False
            if f == "только просмотр" and "closed" not in rows[m.id][1]:
                return False
            if (f == "с названием" and not m.name) or (f == "без названия" and m.name):
                return False
            if f in groups and m.group != f:
                return False
            if f == "как в I444GI04" and not m.factory_match:
                return False
            if f == "роль по коду" and not m.traced_role:
                return False
            if f == "обороты по строкам" and not (m.y and m.x.unit == "об/мин"):
                return False
            if f == "обороты по столбцам" and not (m.y and m.y.unit == "об/мин"):
                return False
            if f == "температура ОЖ" and not (m.coolant_x or m.coolant_y or m.coolant_output):
                return False
            if f == "температура впуска" and not (m.intake_x or m.intake_y or m.unit == "впуск °C+40"):
                return False
            if f == "нагрузка PID 04" and not (m.pid04_x or m.pid04_y):
                return False
            if f == "расход воздуха PID 10" and not (m.pid10_x or m.pid10_y):
                return False
            if f == "дроссель" and not (m.throttle_x or m.throttle_y or m.output_scale in ("%", "п.п.")):
                return False
            if f == "знаковые 2D" and (m.kind != "2D" or m.dtype not in ("s8", "s16")):
                return False
            values, _ = rows[m.id]
            if f == "отличаются от стока" and not values[2]:
                return False
            return not text or m.id in search_hits

        def address_error(text):
            if not text.startswith("@"):
                return ""
            span = maps.file_span(text)
            if span is None:
                return "После @ введите смещение или диапазон по возрастанию, например @0x00087B31-0x00087B34."
            if span[1] >= len(data):
                return f"Смещение за пределами файла. Размер файла {len(data)} байт."
            return ""

        def fill():
            tree.delete(*tree.get_children())
            f, text = flt.get(), query.get().strip().casefold()
            columns = ("id", "hit", "shape", "diff", "name") if range_hits else ("id", "shape", "diff", "name")
            tree.configure(displaycolumns=columns)
            for m in cat.maps:
                if matches(m, f, text):
                    values, tags = rows[m.id]
                    if m.id in range_hits:
                        total, (part, i, _) = range_hits[m.id]
                        values = (*values, f"{total} · {field_label(m, part, i)}")
                    tree.insert("", "end", iid=m.id, tags=tags, values=values)
            summary = f"Показано {len(tree.get_children())} из {len(cat.maps)}"
            if not cat.meta.get("complete", True):
                summary += " · Каталог неполон"
            if text and tree.get_children():
                summary += " · Enter — открыть"
            if not tree.get_children() and text.startswith("@") and self._ed and self._has_draft():
                summary += "\n" + (address_error(text) or "Нет ячейки или узла оси.")
            count.config(text=summary, wraplength=380)
            if self._map_sel and tree.exists(self._map_sel):
                tree.selection_set(self._map_sel)
                tree.see(self._map_sel)
            position_buttons(self._map_sel if tree.selection() else None)

        def pick(_e=None):
            sel = tree.selection()
            if not sel or (self._ed and self._ed["map"].id == sel[0]):
                return
            if not self._drop_pending():
                key = self._ed["map"].id
                if tree.exists(key):
                    tree.selection_set(key)
                    tree.focus(key)
                    tree.see(key)
                else:
                    tree.selection_remove(*sel)
                return
            self._map_sel = sel[0]
            self._show_map(cat.find(sel[0]), right, cat, navigate)
            position_buttons(sel[0])

        current_filter = (flt.get(), query.get())

        def navigate(key):
            nonlocal current_filter
            if not cat.find(key) or not self._drop_pending():
                return False
            self._map_sel = key
            if not tree.exists(key):
                # Updating the search field fires its trace synchronously.
                current_filter = ("все", "")
                flt.set("все")
                query.set("")
                search_hits.clear()
                range_hits.clear()
                fill()
            tree.selection_set(key)
            tree.focus(key)
            tree.see(key)
            self._show_map(cat.find(key), right, cat, navigate)
            position_buttons(key)
            return True

        def filter_maps(*_):
            nonlocal current_filter
            new_filter = (flt.get(), query.get())
            if new_filter == current_filter:
                return
            mode, text = new_filter
            needle = text.strip().casefold()
            search_maps(needle)
            # While entering a byte offset keep the draft until a different result is opened.
            address_query = needle.startswith("@") or re.fullmatch(r"(?:0x)?[0-9a-f]{0,8}", needle)
            keep_draft = mode == current_filter[0] and address_query and self._has_draft()
            if self._ed and not keep_draft and not matches(self._ed["map"], mode, needle):
                if not self._drop_pending():
                    search_maps(current_filter[1].strip().casefold())
                    flt.set(current_filter[0])
                    if query.get() != current_filter[1]:
                        query.set(current_filter[1])
                    return
                self._map_sel = None
                self._ed = None
            current_filter = new_filter
            fill()
            if self._ed is None:
                prompt()

        def prompt():
            for widget in right.winfo_children():
                widget.destroy()
            if not tree.get_children():
                token = query.get().strip()
                if error := address_error(token):
                    hint = error
                elif token.startswith("@") and "-" in token:
                    hint = "В выбранном диапазоне нет ячейки или узла оси. Проверьте фильтр и файл."
                elif token.startswith("@"):
                    hint = "В выбранном списке по этому смещению нет ячейки или узла оси. Проверьте фильтр и файл."
                elif token:
                    hint = "Совпадений в выбранном списке нет. Измените название, адрес или фильтр."
                elif flt.get() == "отличаются от стока":
                    hint = "В этом каталоге отличий от заводских значений нет."
                elif flt.get() == "с названием":
                    hint = "В этом каталоге ни у одной карты нет названия."
                else:
                    hint = "В выбранном списке нет карт."
            else:
                hint = ("Выберите карту слева. В столбце «Отличий» указано, сколько значений и "
                        "точек осей отличаются от заводского образа. Серым выделены карты для просмотра.\n\n"
                        "У карт без установленного назначения можно сравнить значения. "
                        "Физический смысл этих чисел неизвестен.")
            ttk.Label(right, text=hint, wraplength=480, justify="left").pack(anchor="w", pady=8)

        def open_result(event):
            found = tree.selection() or tree.get_children()
            if found:
                tree.focus_set()
                tree.selection_set(found[0])
                tree.focus(found[0])
                tree.see(found[0])
                pick()
                key = found[0]
                if event.keysym == "Return" and self._ed and self._ed["map"].id == key and search_hits.get(key):
                    fields = search_hits[key]
                    if len(fields) > 1:
                        position_bar.nametowidget("to_" + fields[0][0]).focus_set()
                    else:
                        text = query.get().strip().casefold()
                        whole_map = not text.startswith("@") and int(text.removeprefix("0x"), 16) == self._ed["map"].data
                        if not whole_map or event.widget is tree:
                            self._reveal_cell(*fields[0])
            return "break"

        tree.bind("<Return>", open_result)
        search_box.bind("<Return>", open_result)
        search_box.bind("<Down>", open_result)
        search_trace = query.trace_add("write", filter_maps)
        search_box.bind("<Destroy>", lambda _event: query.trace_remove("write", search_trace))
        cb.bind("<<ComboboxSelected>>", filter_maps)
        tree.bind("<<TreeviewSelect>>", pick)
        fill()
        if not self._map_sel:
            prompt()
        else:
            self._show_map(cat.find(self._map_sel), right, cat, navigate)
        return navigate

    def _has_draft(self) -> bool:
        return bool(self._ed and (self._ed["invalid"] or any(self._ed["pending"].values())))

    def _valid_draft(self) -> bool:
        if self._ed and self._ed["invalid"]:
            part, i = min(self._ed["invalid"])
            lo, hi = self._limits(part)
            self.nb.select(self.tab_map)
            self._ed["entries"][part][i][0].focus_set()
            messagebox.showerror("Значение ячейки",
                                 f"{part.upper()}[{i}]: нужно целое от {lo} до {hi}. Исправьте значение.")
            return False
        return True

    def _drop_pending(self) -> bool:
        """True, если неподтверждённых правок карты нет или их можно выбросить."""
        if not self._has_draft():
            return True
        return messagebox.askyesno(
            "Несохранённые ячейки",
            f"В карте {self._ed['map'].id} есть изменённые, но не записанные в "
            "образ ячейки. Отбросить их?")

    def _show_map(self, m, box, cat, navigate):
        for w in box.winfo_children():
            w.destroy()
        data = bytes(self.fw.data)
        bad = self.fw.map_problems(m)
        if self.btn_save.instate(["disabled"]) and not bad:
            bad = ["сохранение этого образа недоступно"]
        ed = self._ed = {
            "map": m, "box": box, "closed": bool(bad), "invalid": set(),
            "catalog": cat, "restrictions": bad,
            "pending": {"data": {}, "x": {}, "y": {}},
            "shown": {"data": m.read(data), "x": m.x.read(data),
                      "y": m.y.read(data) if m.y else []},
            "entries": {"data": {}, "x": {}, "y": {}},
        }

        head = ttk.Frame(box)
        head.pack(fill="x")
        caption = m.title if m.id in m.title else f"{m.id} · {m.title}"
        ttk.Label(head, name="map_title", text=f"{caption} · {m.unit or m.dtype}",
                  font="TkHeadingFont", justify="left", wraplength=490).pack(anchor="w")
        title = ttk.Frame(head)
        title.pack(fill="x")

        def details():
            if "details" not in ed or not ed["details"].winfo_exists():
                ed["details"] = MapDetails(title, m, cat, navigate)
            ed["details"].deiconify()
            ed["details"].lift()

        ttk.Button(title, name="details", text="Адреса и связи…", command=details).pack(side="right")
        ed["field_info"] = ttk.Button(title, name="field_info", text="Поле…", state="disabled",
                                      command=self._field_details)
        ed["field_info"].pack(side="left")
        peer = m.curve_peer
        peer_values = peer.read(data) if peer else None

        def graph():
            if "graph" not in ed:
                ed["graph"] = CurveWindow(title, ed, peer_values)
                if "selection" in ed:
                    ed["graph"].follow(*ed["selection"])
            ed["graph"].deiconify()
            ed["graph"].lift()

        ttk.Button(title, name="graph", text="График…", command=graph).pack(side="right")
        evidence = ("Роль в расчёте прослежена по коду. Влияние на двигатель не проверено."
                    if m.traced_role else f"Назначение: {_mark(m.purpose_trust)}")
        ttk.Label(head, text=f"Структура: {_mark(m.trust)}   {evidence}",
                  wraplength=490).pack(anchor="w")
        for ax in (m.x, m.y):
            if ax and m.shared[ax.name]:
                msg = f"Общая ось {ax.name.upper()} · других карт по каталогу {len(m.shared[ax.name])}"
                if not bad:
                    msg += ". Правка оси меняет и их."
                ttk.Label(head, text=msg, wraplength=490).pack(anchor="w")
        for b in bad:
            ttk.Label(head, text=b, wraplength=490, justify="left").pack(anchor="w")
        note = None
        if m.rpm_peer:
            ttk.Label(head, text="Обороты до поправок. Связь с режимом ХХ — гипотеза. "
                      + m.rpm_summary(data), wraplength=490, justify="left").pack(anchor="w")
        elif m.note:
            axes = (f"Строки X — {m.x.unit or 'коды'}, столбцы Y — {m.y.unit or 'коды'}. "
                    if m.y else f"Ось X — {m.x.unit or 'коды'}. ")
            note = ttk.Label(head, name="map_note", text=axes + m.note, wraplength=490, justify="left")
            note.pack(anchor="w")
        elif m.kind == "2D":
            ttk.Label(head, text=f"строки — ось X 0x{m.x.addr:05X} [{m.x.unit or '?'}], "
                      f"столбцы — ось Y 0x{m.y.addr:05X} [{m.y.unit or '?'}].  "
                      "\nЖирный шрифт — отличие от заводского значения.",
                      ).pack(anchor="w", pady=(4, 0))
        else:
            ttk.Label(head, text=f"ось 0x{m.x.addr:05X} [{m.x.unit or '?'}].  "
                      "Жирный шрифт — отличие от заводского значения.", wraplength=490,
                      ).pack(anchor="w", pady=(4, 0))

        def wrap_header(event):
            width = max(1, event.width - 4)
            for line in head.winfo_children():
                if isinstance(line, ttk.Label) and line.winfo_pixels(line.cget("wraplength") or 0) != width:
                    line.configure(wraplength=width)

        head.bind("<Configure>", wrap_header)

        # Оси и крайние ячейки больших таблиц доступны через обе полосы прокрутки.
        outer = ttk.Frame(box)
        outer.pack(fill="both", expand=True, pady=(6, 0))
        # Reserve room for actions below the scrollable grid on laptop screens.
        cv = tk.Canvas(outer, highlightthickness=0, height=60, width=220)
        ed["canvas"] = cv
        vs = ttk.Scrollbar(outer, orient="vertical", command=cv.yview)
        hs = ttk.Scrollbar(outer, orient="horizontal", command=cv.xview)
        cv.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        hs.pack(side="bottom", fill="x")
        vs.pack(side="right", fill="y")
        cv.pack(side="left", fill="both", expand=True)
        grid = tk.Frame(cv)
        cv.create_window((0, 0), window=grid, anchor="nw")
        grid.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))

        vals = ed["shown"]["data"]
        lo, hi = (min(vals), max(vals)) if vals else (0, 0)
        offset = 2 if m.temperature_y or m.throttle_y or (m.y and m.y.projection_label) else 1
        if m.x.projection_label:
            tk.Label(grid, text=m.x.projection_label).grid(row=0, column=1)
            ed["pid_labels"] = [tk.Label(grid) for _ in range(m.x.n)]
            for row, projection in enumerate(ed["pid_labels"], offset):
                projection.grid(row=row, column=1)
        if m.kind == "2D":
            converted_x = m.temperature_x or m.throttle_x or m.x.projection_label
            start_col = 2 if converted_x else 1
            tk.Label(grid, text=f"X, {m.x.unit}" if m.x.projection_label else "X \\ Y").grid(row=0, column=0)
            if m.temperature_x or m.throttle_x:
                label = "X, %" if m.throttle_x else "Впуск, °C" if m.intake_x else "X, °C"
                tk.Label(grid, text=label).grid(row=0, column=1)
            if m.temperature_x:
                ed["temperatures"] = []
            if m.coolant_y:
                tk.Label(grid, text="Y, ОЖ °C" if converted_x else "ОЖ, °C").grid(row=1, column=0)
            elif m.intake_y or m.throttle_y:
                tk.Label(grid, text="Впуск, °C" if m.intake_y else "Y, %").grid(row=1, column=0)
            elif m.y.projection_label:
                tk.Label(grid, text=m.y.projection_label).grid(row=1, column=0)
            for c in range(m.shape[1]):
                self._cell(grid, "y", c, 0, c + start_col, axis=True)
                if m.temperature_y or m.throttle_y:
                    raw = ed["shown"]["y"][c]
                    text = f"{raw * 100 / 255:.1f}" if m.throttle_y else str(raw - 40)
                    tk.Label(grid, text=text).grid(row=1, column=c + start_col)
                elif m.y.projection_label:
                    text = m.y.projection_display(ed["shown"]["y"][c])
                    tk.Label(grid, text=text).grid(row=1, column=c + start_col)
            for r in range(m.shape[0]):
                if m.throttle_x:
                    pct = ed["shown"]["x"][r] * 100 / 255
                    tk.Label(grid, text=f"{pct:.1f}").grid(row=r + offset, column=1)
                elif m.temperature_x:
                    temp = tk.Label(grid)
                    temp.grid(row=r + offset, column=1)
                    ed["temperatures"].append(temp)
                self._cell(grid, "x", r, r + offset, 0, axis=True)
                for c in range(m.shape[1]):
                    self._cell(grid, "data", r * m.cols + c, r + offset, c + start_col, rng=(lo, hi))
        else:
            x_title = "АЦП" if m.x.unit == "код АЦП" else ("X (код)" if m.temperature_x else "X")
            tk.Label(grid, text=f"X, {m.x.unit}" if m.x.projection_label else x_title).grid(row=0, column=0)
            value_col = 2 if m.temperature_x or m.x.projection_label else 1
            if m.output_scale:
                label = "ОЖ, °C" if m.coolant_output else "Впуск, °C" if m.temperature_output else m.output_scale
                tk.Label(grid, text=label).grid(row=0, column=value_col + 1, padx=8)
                for row, value in enumerate(ed["shown"]["data"], 1):
                    tk.Label(grid, text=str(m.display_value(value))).grid(row=row, column=value_col + 1)
            if m.temperature_x:
                label = "Впуск, °C" if m.intake_x else "ОЖ, °C"
                if m.intake_x and m.coolant_x:
                    label = "ОЖ / впуск, °C"
                tk.Label(grid, text=label).grid(row=0, column=1, padx=8)
                ed["temperatures"] = []
            label = m.id if peer else "значение"
            if m.unit:
                label += f" · {m.unit}"
            tk.Label(grid, text=label).grid(row=0, column=value_col)
            if peer:
                tk.Label(grid, text=f"{peer.id} · {peer.unit or 'просмотр'}").grid(row=0, column=value_col + 1, padx=8)
                for row, value in enumerate(peer_values, 1):
                    tk.Label(grid, text=str(value)).grid(row=row, column=value_col + 1)
            for i in range(m.shape[0]):
                if m.temperature_x:
                    temp = tk.Label(grid)
                    temp.grid(row=i + 1, column=1)
                    ed["temperatures"].append(temp)
                self._cell(grid, "x", i, i + 1, 0, axis=True)
                self._cell(grid, "data", i, i + 1, value_col, rng=(lo, hi))

        ed["comparison"] = ttk.Label(box, text="Выберите ячейку для сравнения с заводским значением.")
        ed["comparison"].pack(anchor="w", pady=(4, 0))
        if bad:
            if note is not None:
                # Reserve room for the selected cell even before it receives focus.
                # Keep trust and read-only warnings visible at every size.
                summary = ttk.Label(head, text=axes, wraplength=490, justify="left")
                more = ttk.Button(title, name="map_description", text="Описание…",
                                  command=lambda: messagebox.showinfo(caption, axes + m.note, parent=box))

                line_height = ed["comparison"].winfo_reqheight()

                def fit_note(_event):
                    full = sum(w.winfo_reqheight() for w in head.winfo_children() if w is not summary)
                    reserve = outer.winfo_reqheight() + 10 + 3 * line_height
                    compact = full + reserve > box.winfo_height()
                    if compact and note.winfo_manager():
                        note.pack_forget()
                        summary.pack(anchor="w")
                        more.pack(side="left")
                    elif not compact and not note.winfo_manager():
                        more.pack_forget()
                        summary.pack_forget()
                        note.pack(anchor="w")

                head.bind("<Configure>", fit_note, add="+")
                binding = box.bind("<Configure>", fit_note, add="+")
                head.bind("<Destroy>", lambda _: box.unbind("<Configure>", binding))
            return
        bar = ttk.Frame(box)
        bar.pack(fill="x", pady=(6, 0))
        ttk.Button(bar, text="Применить к образу",
                   command=self._map_commit).pack(side="left")
        ttk.Button(bar, text="Отменить", command=lambda: self._show_map(m, box, cat, navigate)
                   ).pack(side="left", padx=6)
        ttk.Button(bar, text="Заводские значения",
                   command=self._map_to_stock).pack(side="left")
        shift = ttk.Frame(box)
        shift.pack(fill="x")
        ttk.Label(shift, text="Ко всем ячейкам:").pack(side="left")
        delta = ttk.Entry(shift, width=6)
        delta.insert(0, "+1")
        delta.pack(side="left", padx=4)
        ttk.Button(shift, text="Прибавить",
                   command=lambda: self._map_shift(delta.get())).pack(side="left")
        ttk.Button(shift, name="preview_map", text="Проверить…",
                   command=self._preview_map_draft).pack(side="right")
        ed["pending_label"] = ttk.Label(shift, text="")
        ed["pending_label"].pack(side="left", padx=6)

    def _cell(self, parent, part, i, row, col, axis=False, rng=(0, 0)):
        ed = self._ed
        val = ed["shown"][part][i]
        e = tk.Entry(parent, width=5, justify="right", relief="flat",
                     highlightthickness=1, fg="black", disabledforeground="black",
                     readonlybackground=self._heat(val, rng) if not axis else "#e6e6e6")
        e.insert(0, str(val))
        e.grid(row=row, column=col, padx=0, pady=0)
        ed["entries"][part][i] = (e, axis, rng)
        def compare(_event):
            if self._ed is ed:
                self._select_cell(part, i)

        e.bind("<FocusIn>", compare)
        e.bind("<Button-1>", compare)
        self._style(part, i)
        if ed["closed"]:
            e.config(state="readonly")
            return
        # Native file dialogs and toolbar buttons need not move focus out of an Entry.
        e.draft_value = tk.StringVar(master=e, value=str(val))
        e.configure(textvariable=e.draft_value)
        e.draft_value.trace_add("write", lambda *_: self._cell_edit(part, i))
        e.bind("<Return>", lambda _e: self._cell_edit(part, i, move=True))

    def _select_cell(self, part, i):
        ed = self._ed
        if "selection" not in ed:
            hint = ed["comparison"]
            hint.pack_configure(fill="x")
            hint.configure(justify="left", anchor="w", wraplength=max(1, ed["box"].winfo_width() - 6))
            hint.bind("<Configure>", lambda event: hint.configure(wraplength=max(1, event.width - 6)))
        ed["selection"] = part, i
        ed["field_info"].state(["!disabled"])
        self._update_cell_hint()
        if "graph" in ed:
            ed["graph"].follow(part, i)

    def _field_details(self):
        ed = self._ed
        part, i = ed["selection"]
        m, catalog = ed["map"], ed["catalog"]
        axis = None if part == "data" else m.axis(part)
        width = axis.width if axis else m.width
        address = (axis.addr if axis else m.data) + i * width
        unit = axis.unit if axis else m.unit
        dtype = axis.dtype if axis else m.dtype
        if axis and axis.signed:
            dtype = "s" + str(width * 8)
        impact = catalog.affected_fields(range(address, address + width), self.fw.data)
        limits = list(ed["restrictions"])
        if not limits and maps.needs_confirm(m) and self.safety.get():
            limits.append("Защита блокирует правку: " + trust.describe(m.purpose_trust))
        lines = [ed["comparison"].cget("text"), "",
                 f"Формат {dtype} · {unit or 'физическая единица не установлена'}.",
                 f"Источник текущего значения: байты открытого образа с 0x{address:05X}.",
                 f"Заводское значение и структура: каталог {catalog.sw_id}, дескриптор 0x{m.desc:05X}.",
                 f"Структура: {trust.describe(m.trust)}.",
                 f"Назначение: {trust.describe(m.purpose_trust)}.",
                 "Правка: " + ("; ".join(limits) if limits else "доступна после проверки значений и связанных осей."),
                 "", "Эти же байты в каталоге (номера полей от 1):", *maps.impact_lines(impact)]
        return self._map_text_window(f"{m.id} · Поле 0x{address:05X}", lines)

    def _map_text_window(self, title, lines):
        win = tk.Toplevel(self._ed["box"])
        win.title(title)
        win.geometry("580x340")
        scroll = ttk.Scrollbar(win)
        scroll.pack(side="right", fill="y")
        body = tk.Text(win, wrap="word", padx=10, pady=8, font="TkDefaultFont", yscrollcommand=scroll.set)
        scroll.configure(command=body.yview)
        body.insert("1.0", "\n".join(lines))
        body.configure(state="disabled")
        body.pack(fill="both", expand=True)
        win.bind("<Escape>", lambda _: win.destroy())
        return win

    def _axis_coordinate(self, part, index):
        ed = self._ed
        m = ed["map"]
        prefix = part.upper() + " = "
        if (part, index) in ed["invalid"]:
            return prefix + "ошибка ввода"
        value = ed["pending"][part].get(index, ed["shown"][part][index])
        text = m.coordinate(part, value)
        if index in ed["pending"][part]:
            text += " (черновик)"
        return prefix + text

    def _update_cell_hint(self, changed=None):
        ed = self._ed
        if not ed or "selection" not in ed:
            return
        part, i = ed["selection"]
        m = ed["map"]
        if part == "data":
            address = m.data + i * m.width
            if m.y:
                row, col = divmod(i, m.cols)
                position = f"Строка {row + 1}, столбец {col + 1}"
                axes = (("x", row), ("y", col))
            else:
                position = f"Строка {i + 1}"
                axes = (("x", i),)
        else:
            axis = m.axis(part)
            address = axis.addr + i * axis.width
            where = "строка" if part == "x" else "столбец"
            position = f"Ось {part.upper()}, {where} {i + 1}"
            axes = ((part, i),)
        if changed is not None and changed != (part, i) and changed not in axes:
            return
        coordinates = " · ".join(self._axis_coordinate(axis, node) for axis, node in axes)
        shown, stock = ed["shown"][part][i], self._stock_of(part, i)
        values = f"В образе {shown} · Заводское {stock} · Разница {shown - stock:+d}"
        if (part, i) in ed["invalid"]:
            values += " · Черновик: ошибка ввода"
        elif i in ed["pending"][part]:
            values += f" · Черновик {ed['pending'][part][i]}"
        ed["comparison"].configure(text=f"0x{address:05X} · {position} · {coordinates}\n{values}")

    @staticmethod
    def _heat(v, rng) -> str:
        """Подложка по величине: синее -- меньше, красное -- больше."""
        lo, hi = rng
        t = 0.5 if hi == lo else max(0, min(1, (v - lo) / (hi - lo)))
        cold, warm, mid = (205, 225, 255), (255, 205, 195), (250, 250, 250)
        a, b, k = (cold, mid, t * 2) if t < 0.5 else (mid, warm, (t - 0.5) * 2)
        return "#" + "".join(f"{int(x + (y - x) * k):02x}" for x, y in zip(a, b))

    def _stock_of(self, part, i):
        m = self._ed["map"]
        return m.stock[i] if part == "data" else m.axis(part).stock[i]

    def _style(self, part, i, invalid=False):
        ed = self._ed
        if "graph" in ed:
            ed["graph"].schedule()
        e, axis, rng = ed["entries"][part][i]
        pend = ed["pending"][part]
        cur = pend.get(i, ed["shown"][part][i])
        if part == "x" and "pid_labels" in ed:
            ed["pid_labels"][i].config(text="—" if invalid else ed["map"].x.projection_display(cur))
        if part == "x" and "temperatures" in ed:
            ed["temperatures"][i].config(text="—" if invalid else str(cur - 40))
        bg = "#ff9a9a" if invalid else "#e6e6e6" if axis else self._heat(cur, rng)
        bold = cur != self._stock_of(part, i)
        e.config(bg=bg, readonlybackground=bg,
                 font=("TkFixedFont", 10, "bold" if bold else "normal"),
                 highlightbackground="#e07000" if i in pend else bg,
                 highlightcolor="#e07000" if i in pend else "#0969da")
        if "pending_label" in ed:
            count = sum(len(v) for v in ed["pending"].values())
            msg = f"Правок: {count}" if count else ""
            if ed["invalid"]:
                msg += f"  Ошибок: {len(ed['invalid'])}"
            ed["pending_label"].config(text=msg.strip())

    def _limits(self, part):
        m = self._ed["map"]
        return m.limits if part == "data" else m.axis(part).limits

    def _cell_edit(self, part, i, move=False):
        ed = self._ed
        if not ed or i not in ed["entries"][part]:
            return
        e = ed["entries"][part][i][0]
        text = e.draft_value.get().strip()
        lo, hi = self._limits(part)
        try:
            v = int(text)
            if not lo <= v <= hi:
                raise ValueError
        except ValueError:
            ed["pending"][part].pop(i, None)
            ed["invalid"].add((part, i))
            self._style(part, i, invalid=True)
            self._update_cell_hint((part, i))
            if move:
                self._valid_draft()
            return
        ed["invalid"].discard((part, i))
        if v == ed["shown"][part][i]:
            ed["pending"][part].pop(i, None)
        else:
            ed["pending"][part][i] = v
        self._style(part, i)
        self._update_cell_hint((part, i))
        if move:
            e.tk_focusNext().focus_set()

    def _set_pending(self, part, i, v):
        ed = self._ed
        e = ed["entries"][part][i][0]
        e.draft_value.set(str(v))

    def _map_shift(self, text):
        ed = self._ed
        if not self._valid_draft():
            return
        try:
            d = int(text.strip())
        except ValueError:
            self._say(f"{text!r}: нужно целое со знаком, например +2 или -3")
            return
        lo, hi = self._limits("data")
        new = {i: ed["pending"]["data"].get(i, v) + d for i, v in enumerate(ed["shown"]["data"])}
        out = [i for i, v in new.items() if not lo <= v <= hi]
        if out:
            # Не обрезаем: насыщение в 255 исказило бы форму карты молча.
            messagebox.showerror(
                "Вне разрядности",
                f"{len(out)} ячеек вышли бы за {lo}..{hi}. Ничего не изменено.")
            return
        for i, v in new.items():
            self._set_pending("data", i, v)
        self._say(f"ко всем ячейкам {d:+d} — проверьте и запишите")

    def _map_to_stock(self):
        m = self._ed["map"]
        for part in ("data", "x", "y"):
            for i in self._ed["entries"][part]:
                self._set_pending(part, i, self._stock_of(part, i))
        self._say(f"{m.id}: заводские значения подставлены — проверьте и запишите")

    def _map_commit(self) -> bool:
        notes = self._apply_draft(self.fw)
        if notes is None:
            return False
        self._finish_draft(notes)
        return True

    def _map_inputs(self):
        ed = self._ed
        changes = {part: values.copy() for part, values in ed["pending"].items()}
        expected = {p: {i: ed["shown"][p][i] for i in indexes} for p, indexes in changes.items()}
        return changes, expected

    def _preview_map_draft(self):
        if not self._valid_draft():
            return
        changes, expected = self._map_inputs()
        if not any(changes.values()):
            self._say("Изменённых ячеек или узлов нет.")
            return
        m = self._ed["map"]
        try:
            impact = self.fw.preview_map(m, changes, expected)
        except (ValueError, core.ApplyError) as error:
            messagebox.showerror("Правка недоступна", str(error))
            return
        lines = [f"Затронуты карты: {len(impact)}. Номера ячеек и узлов от 1.", "",
                 *maps.impact_lines(impact)]
        if self.safety.get() and maps.needs_confirm(m):
            lines.extend(["", "Применение закрыто защитой доверия к назначению."])
        return self._map_text_window(f"{m.id} · Проверка черновика", lines)

    def _apply_draft(self, target):
        ed = self._ed
        if not self._valid_draft():
            return None
        m, pend = ed["map"], ed["pending"]
        if not any(pend.values()):
            self._say("изменённых ячеек нет")
            return None
        if not self._guard(m.purpose_trust):
            return None
        changes, expect = self._map_inputs()
        try:
            impact = target.preview_map(m, changes, expect)
            # A separate confirmation is useful when the edit reaches
            # another map. Single-map drafts already have an Apply action.
            if any(key != m.id for key in impact):
                lines = maps.impact_lines(impact)
                detail = "\n".join(lines)
                if len(lines) > 10 or len(detail) > 600:
                    detail = "\n".join(lines[:10])[:560] + "…"
                    detail += "\nПолный перечень доступен по кнопке «Проверить…»."
                if not messagebox.askyesno(
                        "Проверка правки карты",
                        f"Затронуты карты: {len(impact)}. Номера ячеек и узлов от 1.\n\n"
                        f"{detail}\n\nПрименить изменения к образу?"):
                    return None
            return target.set_map(m, changes, expect)
        except (ValueError, core.ApplyError) as e:
            msg = str(e)
            if isinstance(e, core.ApplyError):
                msg += "\n\n" + "\n".join(str(x) for x in e.mismatches[:6])
            messagebox.showerror("Не записано", msg + "\n\nОбраз не изменён.")
            return None

    def _finish_draft(self, notes):
        m = self._ed["map"]
        self._ed["pending"] = {"data": {}, "x": {}, "y": {}}
        self._touch(f"Карта {m.id} · Изменено значений: {len(notes)}\n" + "\n".join(notes), f"Карта · {m.id}")
        self._refresh()


def main() -> int:
    root = tk.Tk()
    try:
        root.call("tk", "scaling", 1.2)
    except tk.TclError:
        pass
    App(root)
    root.geometry("1280x760")
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
