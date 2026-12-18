"""Отчёт для передачи по двум снимкам без путей, журнала и содержимого паспорта."""
from __future__ import annotations

import os
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import __version__, capabilities, checksum, core
from .compare import compare


def _identity(fw):
    if checksum.is_prototype(fw.data):
        return "I414DA01 · точный заводской SHA-256"
    thresholds = fw.m74_thresholds()
    if thresholds:
        return f"{thresholds.software} · код и основной идентификатор М74"
    if fw.sw_id:
        return f"{fw.sw_id} · идентификатор ПО"
    return "ПО не опознано"


@dataclass(frozen=True)
class Handover:
    # Сохраняем именно снимки. Пользователь может заменить любой из файлов
    # между сравнением и экспортом или продолжить работу с другой прошивкой.
    first: bytes
    second: bytes
    paths: tuple[str, str]
    operations: tuple[str, ...] | None = None
    expected_sha256: str | None = None

    def lines(self):
        a, b = core.Firmware(self.first), core.Firmware(self.second)
        report = compare(a, b)
        left, right = capabilities.inspect(a), capabilities.inspect(b)
        title = "отчёт о сохранении" if self.expected_sha256 else "сравнение файлов"
        yield f"OpenCalib {__version__} · {title}"
        if self.expected_sha256:
            if b.sha256() != self.expected_sha256 or not right.checksum_ok:
                raise ValueError("Копия не соответствует подтверждённому результату.")
            yield "Копия повторно открыта после записи. Байты совпали с предпросмотром, КС проверена."
        else:
            yield "Сравниваются два снимка. История правок и проверка после записи неизвестны."
        yield "Совместимость с конкретным ЭБУ и работа двигателя не проверялись."
        for label, fw, state in (("А", a, left), ("Б", b, right)):
            yield ""
            yield f"{label} · {_identity(fw)} · {len(fw)} байт"
            yield f"SHA-256  {fw.sha256().upper()}"
            yield state.checksum_text
            yield f"Карт для просмотра: {state.map_count}"
        yield ""
        yield "Возможности Б при обычной защите"
        yield from right.lines
        if left.map_count > right.map_count:
            yield f"В Б доступно меньше карт ({left.map_count} → {right.map_count}). Сохраните А для просмотра."
        if self.operations is not None:
            yield ""
            yield "Применённые операции с момента открытия или сохранения А"
            if not self.operations:
                yield "Без ручных правок и сценариев."
            for label, count in Counter(self.operations).items():
                yield f"{label} × {count}"
        yield ""
        yield report.summary()
        if report.tail:
            begin = min(len(a), len(b))
            yield f"Дополнительный участок в {'Б' if report.tail > 0 else 'А'}: 0x{begin:05X}–0x{max(len(a), len(b))-1:05X}"
        yield from report.notes
        # Не включать report.files (локальные пути) или текст истории редактора
        # (в нём встречаются байты, введённые напрямую по адресу).
        for title, rows in report.groups.items():
            yield ""
            yield title
            yield from rows
        if report.unassigned:
            yield ""
            yield "Участки без привязки к группам · смещения от начала файла, обе границы включены"
            yield from report.ranges(limit=None)

    def export(self, filename, *, protected=()):
        target = Path(filename)
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise ValueError("Для отчёта выберите отдельный обычный файл.")
        for name in (*self.paths, *protected):
            source = Path(name)
            if target.resolve() == source.resolve() or (
                    source.exists() and target.exists() and source.samefile(target)):
                raise ValueError("Путь отчёта совпадает с прошивкой. Выберите другой файл.")
        # Длинный список диапазонов пишем построчно, не собирая второй отчёт в памяти.
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=target.parent, mode="w", encoding="utf-8",
                delete=False, prefix=".opencalib-report-",
            ) as output:
                temporary = Path(output.name)
                for line in self.lines():
                    output.write(line + "\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, target)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
