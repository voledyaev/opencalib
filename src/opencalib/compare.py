"""Compare file snapshots without changing the open image or its edit history."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import checksum, core, m74, maps, markup, params, passport, trust


@dataclass(frozen=True)
class CellChange:
    part: str
    index: int
    address: int
    position: str
    before: int
    after: int
    unit: str

    def columns(self):
        return (f"0x{self.address:05X}", self.position, self.before, self.after,
                f"{self.after - self.before:+d}", self.unit)


@dataclass
class MapComparison:
    """Keep both snapshots available even after a source file is closed or replaced."""

    table: maps.Map
    before: dict[str, list[int]]
    after: dict[str, list[int]]
    changes: list[CellChange]

    @classmethod
    def read(cls, m, n, a, b):
        def snapshot(table, data):
            return {"data": table.read(data), "x": table.x.read(data),
                    "y": table.y.read(data) if table.y else []}

        before, after = snapshot(m, a), snapshot(n, b)
        changes = []
        for part in ("data", "x", "y"):
            axis = None if part == "data" else m.axis(part)
            start, width = (axis.addr, axis.width) if axis else (m.data, m.width)
            unit = "код" if axis else m.unit or m.dtype
            for i, (old, new) in enumerate(zip(before[part], after[part])):
                if old == new:
                    continue
                if axis:
                    position = f"Ось {part.upper()} · узел {i + 1}"
                elif m.y:
                    row, col = divmod(i, m.cols)
                    position = f"Строка {row + 1}, столбец {col + 1}"
                else:
                    position = f"Строка {i + 1}"
                changes.append(CellChange(part, i, start + i * width, position, old, new, unit))
        # Show degrees and field roles only when both snapshots retain
        # the sensor binding and any extra descriptor required by the label.
        table = n if (m.coolant_x and not n.coolant_x) or (m.group and not n.group) else m
        return cls(table, before, after, changes)

    def coordinates(self, change):
        m = self.table
        if change.part != "data":
            indexes = [(change.part, change.index)]
        elif m.y:
            r, c = divmod(change.index, m.cols)
            indexes = [("x", r), ("y", c)]
        else:
            indexes = [("x", change.index)]
        parts = []
        for part, i in indexes:
            a, b = self.before[part][i], self.after[part][i]
            unit = m.axis(part).unit or "код"
            if part == "x" and m.coolant_x:
                a, b, unit = a - 40, b - 40, "°C"
            value = str(a) if a == b else f"{a} → {b}"
            parts.append(f"{part.upper()} = {value} {unit}")
        return "   ·   ".join(parts)


@dataclass
class Report:
    files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    groups: dict[str, list[str]] = field(default_factory=dict)
    maps: dict[str, MapComparison] = field(default_factory=dict)
    links: dict[tuple[str, int], tuple[str, str]] = field(default_factory=dict)
    changed: int = 0
    tail: int = 0
    remaining: bytearray = field(default_factory=bytearray)

    @property
    def unassigned(self):
        return self.remaining.count(1)

    def summary(self):
        if not self.changed and not self.tail:
            return "Содержимое файлов совпадает."
        unknown = self.unassigned
        label = "Различия в общей части" if self.tail else "Изменено байтов"
        text = (f"{label}: {self.changed}   ·   "
                f"В группах: {self.changed - unknown}   ·   Без привязки: {unknown}")
        if self.tail:
            text += f"   ·   Только в {'Б' if self.tail > 0 else 'А'}: {abs(self.tail)}"
        return text

    def add(self, title, text, addresses, link=None):
        rows = self.groups.setdefault(title, [])
        if link:
            self.links[title, len(rows)] = link
        rows.append(text)
        # A byte may belong to an axis, a table and several edit sets.
        # Count each physical byte once in the summary and keep every link in the groups.
        for pos in addresses:
            self.remaining[pos] = 0

    def ranges(self, limit=30):
        count = 0
        for match in re.finditer(b"\x01+", self.remaining):
            count += 1
            if limit is not None and count > limit:
                continue
            start, end = match.span()
            if end == start + 1:
                yield f"0x{start:05X}"
            else:
                yield f"0x{start:05X}–0x{end - 1:05X}  (байтов: {end - start})"
        if limit is not None and count > limit:
            yield f"Ещё участков: {count - limit}. Показаны первые {limit}."

    def sections(self, limit=30):
        yield "Сравнение А → Б", self.files
        yield self.summary(), self.notes
        yield from self.groups.items()
        if self.unassigned:
            yield "Участки без привязки к группам", self.ranges(limit)


def _identify(fw, report, label):
    view = fw.m74_thresholds()
    sw = view.software if view else fw.sw_id
    try:
        profile = fw._csum_params()
        status = "совпадает" if checksum.verify(bytes(fw.data), profile) else "НЕ СОВПАДАЕТ"
        if isinstance(profile, checksum.PrototypeParams):
            status = profile.summary(fw.data)
        else:
            status = f"{getattr(profile, 'label', 'КС')} {status}"
    except checksum.UnsupportedECU:
        profile = None
        status = "КС не проверена"
    report.files.append(f"{label}   {fw.path}   ·   {sw or 'ПО не опознано'}   ·   "
                        f"{len(fw)} байт   ·   {status}\n     SHA-256  {fw.sha256().upper()}")
    return sw, profile


def _parameters(a, b, report):
    binding = m74.inspection_profile(a.data)
    if binding and binding == m74.inspection_profile(b.data):
        _m74_fields(a, b, binding[1], report)
        return
    right = {p.key: p for p in b.params()}
    left = {p.key: p for p in a.params()}
    if left.keys() != right.keys():
        report.notes.append("Доступные параметры различаются. Сопоставлены только общие поля.")
    for key, p in left.items():
        if key not in right:
            continue
        q = right[key]
        if (p.unit != q.unit or len(p.slots) != len(q.slots)
                or any((s.addr, s.width, s.formula, s.label) != (t.addr, t.width, t.formula, t.label)
                       for s, t in zip(p.slots, q.slots))):
            report.notes.append(f"{key} пропущен. Различаются поля или единицы.")
            continue
        try:
            old, new = p.read(a.data), q.read(b.data)
        except ValueError as error:
            report.notes.append(f"{key} пропущен. {error}")
            continue
        level = trust.worst([p.trust, q.trust])
        for s, x, y in zip(p.slots, old, new):
            if x != y:
                report.add("Параметры", f"{p.title} · {s.label}   {x} → {y} {p.unit}   "
                           f"[{trust.LABEL[level]}]   0x{s.addr:05X}", range(s.addr, s.addr + s.width))


def _m74_fields(a, b, fields, report):
    # Read access to thresholds is independent of write eligibility. Changes to
    # the second channel remain visible even when they rule out the two-parameter profile.
    old, new = a.m74_thresholds(), b.m74_thresholds()

    def add(title, addr, width, x, y, unit):
        if x != y:
            report.add("Пороги М74 по коду программы",
                       f"{title}   {x} → {y} {unit}   0x{addr:05X}", range(addr, addr + width))

    for p in params.for_m74_layout(fields):
        for s in p.slots:
            add(f"{p.title} · {s.label}", s.addr, s.width, s.read(a.data), s.read(b.data), p.unit)
    for i, label in enumerate(("отключение", "включение")):
        add(f"Второй канал вентилятора · {label}", fields["second"][i], 1,
            old.second[i], new.second[i], "°C")
    add("Условная поправка вентилятора", fields["correction"], 1,
        -old.correction, -new.correction, "°C")
    if "rpm_gate" in fields:
        add("Байт выбора пары оборотов", fields["rpm_gate"], 1, old.rpm_gate, new.rpm_gate, "(код)")
        for i, label in enumerate(("отсечка впрыска", "регулятор оборотов"), 2):
            add(f"Вторая пара · {label}", fields["rpm"][i], 2, old.rpm[i], new.rpm[i], "об/мин")


def _set_state(data, edits):
    if all(data[e.addr] == e.expect for e in edits):
        return "заводские байты"
    if all(data[e.addr] == e.value for e in edits):
        return "все байты набора"
    return "иные значения"


def _functions(a, b, report):
    for key, group in markup.functions(a.sw_id or "").items():
        if group.get("error"):
            report.notes.append(f"Набор {key} пропущен. {group['error']}")
            continue
        edits = a.plan(key)
        if any(not 0 <= e.addr < len(a) for e in edits):
            report.notes.append(f"Набор {key} выходит за границы файлов.")
            continue
        changed = {e.addr for e in edits if a.data[e.addr] != b.data[e.addr]}
        if not changed:
            continue

        level = trust.LABEL.get(group.get("trust"), "не проверено")
        report.add("Совпадения с наборами правок", f"{group['title']}   [{level}]   "
                   f"{_set_state(a.data, edits)} → {_set_state(b.data, edits)}   ·   "
                   f"различий по адресам: {len(changed)}", changed)


def _service_data(a, b, report):
    # Report only the locations of identifier and record areas. Keep their
    # contents out of the report for both files (docs/I444GI04.md, section 7a).
    if a.sw_id != "I444GI04":
        return
    title = "Служебные области"
    pos = range(0x70000, 0x70011)
    count = sum(a.data[i] != b.data[i] for i in pos)
    if count:
        report.add(title, f"0x70000 · заводская заглушка VIN · различий в байтах: {count}. "
                   "По ней нельзя судить о VIN в паспорте ЭБУ.", pos)
    if len(a) != passport.EEP_END:
        return
    start = passport.EEP_START
    count = sum(x != y for x, y in zip(a.data[start:], b.data[start:]))
    if count:
        report.add(title, f"0x{start:05X}–0x{passport.EEP_END-1:05X} · область EEPROM · "
                   f"различий в байтах: {count}. Содержимое записей не расшифровано.",
                   range(start, passport.EEP_END))


def _monitors(a, b, report):
    first, left = a.monitors()
    second, right = b.monitors()
    if not first and not second:
        return
    if (not first or not second or (first.mask, first.count, first.tables)
            != (second.mask, second.count, second.tables)):
        report.notes.append("Различаются таблицы мониторов. Их состояния не сопоставлены.")
        return
    level = trust.LABEL[trust.worst([first.trust, second.trust])]
    other = {m.addr: m for m in right}
    if {m.addr: m.codes for m in left} != {m.addr: m.codes for m in right}:
        report.notes.append("Привязки кодов диагностики различаются. Сравнены только совпадающие строки.")
    for m in left:
        peer = other.get(m.addr)
        if not peer or m.codes != peer.codes or m.value == peer.value:
            continue
        report.add("Классы мониторов диагностики",
                   f"{', '.join(m.names)}   {m.value} → {peer.value}   [{level}]   0x{m.addr:05X}",
                   [m.addr])


def _delta(old, new, cols=None):
    changes = [i for i, (x, y) in enumerate(zip(old, new)) if x != y]
    i = changes[0]
    if cols:
        r, c = divmod(i, cols)
        where = f"строка {r + 1}, столбец {c + 1}"
    else:
        where = f"позиция {i + 1}"
    return f"{len(changes)} из {len(old)}   ·   первое отличие, {where}   {old[i]} → {new[i]}"


def _maps(a, b, report):
    left, right = a.map_catalog(), b.map_catalog()
    if not left or not right:
        return
    # Check factory-only access separately for each file.
    if any(m.read_only for m in left.maps + right.maps) or (
            left.factory_only_missing or right.factory_only_missing):
        report.notes.append("Карты только для заводского просмотра исключены из сравнения.")
    peers = {m.data: m for m in right.maps if not m.read_only}
    axes = {}
    skipped = []
    for m in left.maps:
        if m.read_only:
            continue
        n = peers.get(m.data)
        if (not n or m.problems(a.data, left.dpp) or n.problems(b.data, right.dpp)
                or (m.dtype, m.shape, m.desc) != (n.dtype, n.shape, n.desc)):
            skipped.append(m.id)
            continue
        end = m.data + m.width * m.size
        data_changed = a.data[m.data:end] != b.data[m.data:end]
        axis_changed = False
        for axis in (m.x, m.y):
            if not axis:
                continue
            stop = axis.addr + axis.width * axis.n
            if a.data[axis.addr:stop] != b.data[axis.addr:stop]:
                axis_changed = True
                key = axis.addr, axis.dtype, axis.n, axis.signed
                axes.setdefault(key, (axis, []))[1].append((m.id, axis.name))
        if not data_changed and not axis_changed:
            continue
        pair = MapComparison.read(m, n, a.data, b.data)
        report.maps[m.id] = pair
        if data_changed:
            detail = _delta(pair.before["data"], pair.after["data"], m.cols if m.y else None)
            name = pair.table.title if pair.table.name else m.id
            if m.id not in name:
                name = f"{m.id} · {name}"
            report.add("Ячейки карт", f"{name}   [{trust.LABEL[pair.table.purpose_trust]}]   "
                       f"{detail} {m.unit or m.dtype}", range(m.data, end), (m.id, "data"))
    for axis, users in axes.values():
        detail = _delta(axis.read(a.data), axis.read(b.data))
        names = ", ".join(f"{key} {part.upper()}" for key, part in users)
        report.add("Узлы осей", f"0x{axis.addr:05X}   {detail} (код)   ·   {names}",
                   range(axis.addr, axis.addr + axis.width * axis.n), users[0])
    if skipped:
        report.notes.append(f"Карты без подтверждённой структуры пропущены ({len(skipped)}): "
                            + ", ".join(skipped))


def compare(a: core.Firmware, b: core.Firmware) -> Report:
    """Compare A to B byte by byte even when definitions are unverified."""
    report = Report()
    report.remaining = bytearray(x != y for x, y in zip(a.data, b.data))
    report.changed = report.unassigned
    report.tail = len(b) - len(a)
    sw, first = _identify(a, report, "А")
    other, second = _identify(b, report, "Б")
    if not report.changed and not report.tail:
        return report
    if report.tail:
        reason = "Разные размеры файлов"
    elif not sw or sw != other:
        reason = "Нет общего однозначного ID программы"
    elif not first or type(first) is not type(second) or first.pos != second.pos:
        reason = "Не подтверждена общая схема контрольной суммы"
    elif isinstance(first, checksum.Params) and (
            first.page_base != second.page_base or first.routine != second.routine):
        reason = "Различаются области расчёта контрольной суммы"
    elif isinstance(first, checksum.Params) and first.page_base == 0x300 and (
            a.data[:0x70000] != b.data[:0x70000] or not a.m74_thresholds() or not b.m74_thresholds()):
        reason = "Код программы М74 различается или не подтверждён"
    else:
        reason = ""
    if reason:
        report.notes.append(f"{reason}. Только побайтовое сравнение.")
        return report
    if a.sw_id == b.sw_id:
        for section in (_parameters, _functions, _maps, _monitors, _service_data):
            try:
                section(a, b, report)
            except (ValueError, KeyError) as error:
                report.notes.append(f"Часть разметки не проверена. {error}")
    else:
        report.notes.append("Для файлов доступна разная разметка. Сопоставлена только сумма.")
    fields = [i for i in first.pos if a.data[i] != b.data[i]]
    if fields:
        report.add("Поля контрольной суммы", f"Изменено байтов: {len(fields)}", fields)
    if len(report.groups) > 1:
        report.notes.append("Группы могут пересекаться. В сводке каждый байт учтён один раз.")
    return report
