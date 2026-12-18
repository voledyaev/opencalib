"""Предпросмотр именно тех байтов, которые получит пользователь после пересчёта КС."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from . import capabilities, core
from .compare import compare


@dataclass(frozen=True)
class Preview:
    data: bytes
    text: str


def prepare(fw: core.Firmware, original: bytes, *, protected=True, detailed=False) -> Preview:
    staged, _ = fw.prepare_save()
    # Повторно определяем профиль без кэша, как при открытии файла с диска.
    candidate = core.Firmware(bytes(staged.data))
    source = core.Firmware(original)
    after = capabilities.inspect(candidate, protected=protected)
    if not after.checksum_ok:
        raise ValueError("После пересчёта не удалось подтвердить КС будущего файла.")
    report = compare(source, candidate)
    fields = candidate._csum_params().pos
    changed = sum(original[i] != candidate.data[i] for i in fields)
    if detailed:
        before = capabilities.inspect(source, protected=protected)
        count = before.map_count
    else:
        catalog = source.map_catalog()
        count = len(catalog.maps) if catalog else 0
    lines = [f"Относительно исходного файла · {len(candidate)} байт",
             report.summary(), f"Из них в полях КС: {changed}. КС копии проверена."]
    if changed and report.changed == changed:
        lines.append("Изменятся только байты контрольной суммы.")
    if count and not after.map_count:
        lines.append("В копии каталог карт будет недоступен. Сохраните исходный файл для просмотра.")
    if detailed or count or after.map_count:
        lines.append(f"Карт при открытии: {count} → {after.map_count}.")
    if detailed:
        lines[0] = f"Сравнение со снимком при последнем открытии или сохранении · {len(candidate)} байт"
        lines.insert(1, "Исходный снимок · " + before.checksum_text)
        if not report.changed:
            lines.append(f"Без привязки: {report.unassigned}")
        lines.extend(["", "После открытия копии", *after.lines])
        for title, rows in report.groups.items():
            lines.extend(["", title, *rows[:24]])
            if len(rows) > 24:
                lines.append(f"Показаны первые 24 из {len(rows)} строк этой группы.")
        if report.unassigned:
            lines.extend(["", "Участки без привязки", *report.ranges(24)])
    else:
        lines.append("После открытия копии · " + after.lines[1])
    return Preview(bytes(candidate.data), "\n".join(lines))


def check_copy(source: str, destination: str, original: bytes):
    """Выбор ссылки на исходник не должен превращать «Сохранить как» в его замену."""
    # Firmware.save разрешает путь до проверки существования. В частности,
    # missing/../source.bin может не существовать, хотя целью станет source.bin.
    target = os.path.realpath(destination)
    if os.path.exists(target) and os.path.samefile(source, target):
        raise ValueError("Выбран исходный файл. Укажите другое имя для копии.")
    if not os.path.isfile(source) or Path(source).read_bytes() != original:
        raise ValueError("Исходный файл на диске изменился или недоступен. Проверьте исходник.")
