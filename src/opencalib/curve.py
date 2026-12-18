"""Сравнение узлов карты из каталога, образа в памяти и черновика."""

import tkinter as tk
from tkinter import ttk
from typing import NamedTuple


class Series(NamedTuple):
    name: str
    color: str
    x: list
    values: list
    dash: tuple = ()
    fixed_x: int = None


def _ticks(low, high, count):
    """Целочисленные деления, включая оба края, без повторов на малом диапазоне."""
    if isinstance(low, float) or isinstance(high, float):
        if low == high:
            return [low]
        return list(dict.fromkeys(round(low + (high - low) * i / count, 1) for i in range(count + 1)))
    steps = min(high - low, count)
    if not steps:
        return [low]
    return [low + round((high - low) * i / steps) for i in range(steps + 1)]


class CurveWindow(tk.Toplevel):
    """Кривые текущей карты редактора или двух снимков из сравнения."""

    def __init__(self, parent, ed=None, peer_values=None, *, comparison=None):
        super().__init__(parent)
        self.ed = ed
        self.comparison = comparison
        self.peer_values = peer_values
        self.index = 0
        self.row = 0
        self.job = None
        self.points = []
        m = self.table = comparison.table if comparison else ed["map"]
        self.title(f"График А → Б · {m.title}" if comparison else f"График · {m.title}")
        self.minsize(570, 390)
        self.bind("<Escape>", lambda _: self.destroy())
        self.bind("<Left>", lambda _: self.select(self.index - 1))
        self.bind("<Right>", lambda _: self.select(self.index + 1))
        self.axis = "Y" if m.y else "X"
        if m.y:
            bar = ttk.Frame(self)
            bar.pack(fill="x", padx=12, pady=(8, 0))
            bar.columnconfigure((0, 1), weight=1, uniform="axes")
            ttk.Label(bar, text="По горизонтали").grid(row=0, column=0, sticky="w")
            self.direction = ttk.Combobox(bar, width=20, state="readonly",
                                          values=[self._label("Y"), self._label("X")])
            self.direction.current(0)
            self.direction.grid(row=1, column=0, sticky="ew", padx=(0, 12))
            self.direction.bind("<<ComboboxSelected>>", self._change_axis)
            self.fixed_label = ttk.Label(bar)
            self.fixed_label.grid(row=0, column=1, sticky="w")
            self.rows = ttk.Combobox(bar, width=20, state="readonly")
            self.rows.grid(row=1, column=1, sticky="ew")
            self.rows.bind("<<ComboboxSelected>>", self._choose_slice)
        self._configure_axis()
        self.unit = m.output_scale or m.unit or f"код {m.dtype}"
        self.status = ttk.Label(self, wraplength=550, justify="left")
        self.status.pack(anchor="w", padx=12, pady=6)
        self.coordinate_legend = None
        if m.x.projection_label or (m.y and m.y.projection_label):
            self.coordinate_legend = ttk.Frame(self, padding=(12, 0, 12, 5))
            self.coordinate_legend.pack(side="bottom", fill="x")
            self.coordinate_legend.columnconfigure(1, weight=1)
            self.legend_labels = []
        self.canvas = tk.Canvas(self, width=710, height=395, bg="white", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _: self.schedule())
        self.canvas.bind("<Motion>", self._nearest)
        self.schedule()

    def destroy(self):
        if self.job is not None:
            self.after_cancel(self.job)
        if self.ed is not None:
            self.ed.pop("graph", None)
        super().destroy()

    def schedule(self):
        # Сдвиг всей карты вызывает трассировку для каждой ячейки.
        if self.job is None:
            self.job = self.after_idle(self._draw)

    def _label(self, axis):
        m = self.table
        if axis == "X" and m.intake_x:
            return "X, ОЖ или впуск °C" if m.coolant_x else "X, впуск °C"
        if axis == "Y" and m.intake_y:
            return "Y, впуск °C"
        if (m.y if axis == "Y" else m.x).unit == "дроссель":
            return f"{axis}, дроссель %"
        if m.coolant_x and m.coolant_y:
            return "X, ОЖ ранее °C" if axis == "X" else "Y, ОЖ сейчас °C"
        horizontal = m.y if axis == "Y" else m.x
        coolant = m.coolant_y if axis == "Y" else m.coolant_x
        return f"{axis}, ОЖ °C" if coolant else f"{axis}, {horizontal.unit or 'код'}"

    def _configure_axis(self):
        m = self.table
        self.throttle = m.throttle_y if self.axis == "Y" else m.throttle_x
        self.offset = 40 if (m.temperature_y if self.axis == "Y" else m.temperature_x) else 0
        self.x_label = self._label(self.axis)
        if self.offset and not (m.intake_y if self.axis == "Y" else m.intake_x) and not (m.coolant_x and m.coolant_y):
            self.x_label = "ОЖ, °C"
        if m.y:
            self.fixed_axis = "X" if self.axis == "Y" else "Y"
            title = "Строка" if self.axis == "Y" else "Столбец"
            self.fixed_label.configure(text=f"{title} ({self._label(self.fixed_axis)})")
            self._slice_labels()

    def _slice_labels(self):
        # The index stays authoritative even if two knots display the same percentage.
        part = self.fixed_axis.lower()
        if self.comparison:
            before, after = self.comparison.before[part], self.comparison.after[part]
        else:
            before = self.ed["shown"][part]
            changes = {} if self.ed["invalid"] else self.ed["pending"][part]
            after = [changes.get(i, v) for i, v in enumerate(before)]

        def label(i, a, b):
            left = self._fixed_value(a)
            if a != b:
                left += " → " + self._fixed_value(b)
                if not self.comparison:
                    left += " (черновик)"
            return f"{i + 1} · {left}"

        values = tuple(label(i, a, b) for i, (a, b) in enumerate(zip(before, after)))
        if self.rows.cget("values") != values:
            self.rows.configure(values=values)
        if self.rows.current() != self.row:
            self.rows.current(self.row)

    def _fixed_value(self, value):
        m = self.table
        if (m.temperature_y if self.fixed_axis == "Y" else m.temperature_x):
            return f"{value - 40} °C"
        if (m.throttle_y if self.fixed_axis == "Y" else m.throttle_x):
            return f"{value * 100 / 255:.1f} %"
        return str(value)

    def _change_axis(self, _event):
        axis = ("Y", "X")[self.direction.current()]
        if self.axis != axis:
            # Keep the same cell. The fixed slice and cursor exchange coordinates.
            self.axis = axis
            self.row, self.index = self.index, self.row
            self.points = []
            self._configure_axis()
            self.schedule()

    def _choose_slice(self, _event):
        self.follow(self.fixed_axis.lower(), self.rows.current())

    def follow_change(self, part, i):
        """Put an explicitly selected changed axis on the horizontal scale."""
        if self.table.y and part in ("x", "y") and self.axis != part.upper():
            self.direction.current(0 if part == "y" else 1)
            self._change_axis(None)
        self.follow(part, i)

    def follow(self, part, i):
        m = self.table
        if not m.y:
            self.select(i)
            return
        fixed, cursor = self.row, self.index
        if part == "data":
            row, col = divmod(i, m.cols)
            fixed, cursor = (row, col) if self.axis == "Y" else (col, row)
        elif part == self.fixed_axis.lower():
            fixed = i
        else:
            cursor = i
        if self.row != fixed:
            self.row = fixed
            self.rows.current(fixed)
            self.schedule()
        self.select(cursor)

    def _series(self):
        m = self.table

        def line(name, color, x, y, values, dash=()):
            if not m.y:
                if m.output_scale:
                    values = [m.display_value(v) for v in values]
                return Series(name, color, x, values, dash)
            if self.axis == "X":
                return Series(name, color, x, values[self.row::m.cols], dash, y[self.row])
            start = self.row * m.cols
            return Series(name, color, y, values[start:start + m.cols], dash, x[self.row])

        if self.comparison:
            a, b = self.comparison.before, self.comparison.after
            return [line("Файл А", "#065eb4", a["x"], a["y"], a["data"], (5, 4)),
                    line("Файл Б", "#b34100", b["x"], b["y"], b["data"])]

        ed = self.ed
        shown, pending = ed["shown"], ed["pending"]
        lines = [
            line("Заводские", "#576674", m.x.stock, m.y.stock if m.y else [], m.stock, (5, 4)),
            line("В образе", "#065eb4", shown["x"], shown["y"], shown["data"]),
        ]
        if self.peer_values is not None:
            lines.append(Series(f"{m.curve_peer.id} в образе", "#127553",
                                shown["x"], self.peer_values, (2, 3)))
        if not ed["invalid"] and any(pending.values()):
            def draft(part):
                return [pending[part].get(i, v) for i, v in enumerate(shown[part])]

            lines.append(line("Черновик", "#b34100", draft("x"), draft("y"), draft("data")))
        return lines

    def _draw(self):
        self.job = None
        cv = self.canvas
        cv.delete("all")
        if self.table.y:
            self._slice_labels()
        self.lines = self._series()
        self.by_index = any(a >= b for s in self.lines for a, b in zip(s.x, s.x[1:]))
        position = "столбца" if self.axis == "Y" else "строки"
        messages = []
        if self.ed and self.ed["invalid"]:
            messages.append("Ошибка ввода. Черновик скрыт до исправления.")
        if self.by_index:
            messages.append(f"{self.axis} не возрастает. Точки показаны по номеру {position}.")
        self.status.configure(text=" ".join(messages) or
                              "Наведите указатель на точку или выберите её клавишами ← →.")
        if self.coordinate_legend is not None:
            self._layout_coordinate_legend()
        self.bottom = cv.winfo_height() - 59
        if self.coordinate_legend is None:
            self.bottom -= 24 * len(self.lines)
        left, right, top = 66, cv.winfo_width() - 38, 34
        self.points = []
        if right <= left or self.bottom <= top:
            return
        x_label = f"Номер {position}" if self.by_index else self.x_label
        xs = [list(range(1, len(s.x) + 1)) if self.by_index else
              [x - self.offset for x in s.x] for s in self.lines]
        xmin, xmax = min(min(row) for row in xs), max(max(row) for row in xs)
        ymin = min(min(s.values) for s in self.lines)
        ymax = max(max(s.values) for s in self.lines)

        def px(x):
            if xmin == xmax:
                return (left + right) / 2
            return left + (right - left) * (x - xmin) / (xmax - xmin)

        def py(y):
            if ymin == ymax:
                return (top + self.bottom) / 2
            return self.bottom - (self.bottom - top) * (y - ymin) / (ymax - ymin)

        cv.create_text(12, 12, anchor="w", text=f"Значение, {self.unit}", fill="#233c53")
        cv.create_text(right, 12, anchor="e", text=x_label, fill="#233c53")
        for y in _ticks(ymin, ymax, max(1, (self.bottom - top) // 40)):
            cv.create_line(left, py(y), right, py(y), fill="#dbe2eb")
            cv.create_text(left - 10, py(y), text=y, anchor="e", fill="#364657")
        for x in _ticks(xmin, xmax, max(1, (right - left) // 80)):
            cv.create_line(px(x), top, px(x), self.bottom, fill="#e3e8ee")
            tick = f"{x * 100 / 255:.1f}" if self.throttle and not self.by_index else x
            cv.create_text(px(x), self.bottom + 18, text=tick, fill="#364657")
        for row, (s, axis) in enumerate(zip(self.lines, xs)):
            points = [(px(x), py(y)) for x, y in zip(axis, s.values)]
            self.points.append(points)
            if not self.by_index and len(points) > 1:
                cv.create_line(points, fill=s.color, width=2, dash=s.dash)
            # Совпавшие узлы видны как вложенные окружности.
            r = len(xs) - row + 1
            for x, y in points:
                cv.create_oval(x - r, y - r, x + r, y + r, outline=s.color, width=2)
            if self.coordinate_legend is None:
                y = self.bottom + 70 + row * 24
                cv.create_line(16, y, 46, y, fill=s.color, width=2, dash=s.dash)
                cv.create_text(56, y, text=s.name, anchor="w", fill=s.color)
        self.select(self.index)

    def _layout_coordinate_legend(self):
        # Text wraps independently per file or draft, including when both axes have projections.
        if len(self.legend_labels) != len(self.lines):
            for child in self.coordinate_legend.winfo_children():
                child.destroy()
            self.legend_labels.clear()
            for row, series in enumerate(self.lines):
                sample = tk.Canvas(self.coordinate_legend, width=30, height=12, highlightthickness=0)
                sample.grid(row=row, column=0, padx=(0, 8), sticky="w")
                sample.create_line(0, 6, 30, 6, fill=series.color, width=2, dash=series.dash)
                label = ttk.Label(self.coordinate_legend, justify="left", foreground=series.color)
                label.grid(row=row, column=1, sticky="ew")
                self.legend_labels.append(label)
        for label in self.legend_labels:
            label.configure(wraplength=max(1, self.canvas.winfo_width() - 68))

    def _nearest(self, event):
        if self.points and event.y <= self.bottom + 10:
            _, i = min(((x - event.x) ** 2 + (y - event.y) ** 2, i)
                       for points in self.points for i, (x, y) in enumerate(points))
            if i != self.index:
                self.select(i)

    def select(self, i):
        length = self.table.x.n if self.axis == "X" else self.table.y.n
        self.index = max(0, min(i, length - 1))
        if not self.points:
            return
        i, cv = self.index, self.canvas
        cv.delete("cursor")
        position = "Столбец" if self.axis == "Y" else "Строка"
        cv.create_text(16, self.bottom + 46, anchor="w", fill="#233c53", tags="cursor",
                       text=f"{position} {i + 1} из {len(self.points[0])} · сравнение по номеру ячейки")
        for row, (s, points) in enumerate(zip(self.lines, self.points)):
            x, y = points[i]
            cv.create_oval(x - 8, y - 8, x + 8, y + 8, outline=s.color, width=2, tags="cursor")
            if self.coordinate_legend is not None:
                # Series retain each snapshot's original codes, also for the fixed slice.
                axes = {self.axis.lower(): s.x[i]}
                if s.fixed_x is not None:
                    axes[self.fixed_axis.lower()] = s.fixed_x
                coordinates = " · ".join(f"{axis.upper()} = {self.table.coordinate(axis, axes[axis])}"
                                         for axis in sorted(axes))
                self.legend_labels[row].configure(text=f"{s.name} · {coordinates} · "
                                                       f"Значение {s.values[i]} {self.unit}")
                continue
            value = f"{s.x[i] - self.offset} °C (код {s.x[i]})" if self.offset else str(s.x[i])
            if self.throttle:
                value = f"{s.x[i] * 100 / 255:.1f} % (код {s.x[i]})"
            fixed = ""
            if s.fixed_x is not None:
                fixed = f"{self.fixed_axis} = {self._fixed_value(s.fixed_x)}   "
            cv.create_text(210, self.bottom + 70 + row * 24, text=f"{fixed}{self.axis} = {value}",
                           anchor="w", fill=s.color, tags="cursor")
            cv.create_text(416, self.bottom + 70 + row * 24, text=f"{s.values[i]} {self.unit}",
                           anchor="w", fill=s.color, tags="cursor")
