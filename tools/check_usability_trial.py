"""Проверяет файлы участника по заданиям 1–5 из docs/USABILITY.md."""
import argparse
import sys
from pathlib import Path

from prepare_usability_trial import sample_files

from opencalib import capabilities, core

EXPECTED_COPY = "7dd42de272218c71518bfbae5bcc8da5ebcf35f57f74e6a902dc0049b25e51e8"


def check(folder, manual=None, scenario=None):
    if (manual is None) != (scenario is None):
        raise ValueError("Для заданий 4–5 укажите обе копии: --manual и --scenario.")
    originals = sample_files()
    for name, expected in originals.items():
        if (folder / name).read_bytes() != expected:
            raise ValueError(f"{name}: исходный файл отличается от учебного.")
    yield f"Исходные файлы совпали с учебными: {len(originals)}."
    diff = [i for i, (a, b) in enumerate(zip(originals["A.bin"], originals["B.bin"])) if a != b]
    if diff != [0x10f, 0x110]:
        raise ValueError("Учебная пара A/B отличается от задания.")
    yield "1 · A/B: два байта, 0x0010F–0x00110."
    state = capabilities.inspect(core.Firmware(originals["I414DA01.bin"]))
    if state.can_save or state.checksum_ok is not False or state.map_count != 132:
        raise ValueError("2 · Возможности I414DA01 расходятся с заданием.")
    yield "2 · I414DA01: 132 карты, заводское расхождение КС, сохранение закрыто."
    fw = core.Firmware(originals["I464SG03.bin"])
    prepared, _ = fw.prepare_save()
    changed = {i for i, (a, b) in enumerate(zip(fw.data, prepared.data)) if a != b}
    if (changed != set(fw._csum_params().pos) or len(changed) != 4
            or capabilities.inspect(fw).map_count != 27
            or capabilities.inspect(prepared).map_count != 0):
        raise ValueError("3 · Прогноз для I464SG03 расходится с заданием.")
    yield "3 · I464SG03: при пересчёте меняются четыре байта КС, доступно 27 → 0 карт."
    if manual is None:
        yield "4–5 · Копии для проверки не указаны."
        return
    if manual.samefile(scenario):
        raise ValueError("Дважды выбран один файл. Для заданий 4–5 нужны две отдельные копии.")
    copies = []
    for label, path in (("Ручная правка", manual), ("Сценарий", scenario)):
        copy = core.Firmware.load(path)
        if copy.sha256() != EXPECTED_COPY:
            raise ValueError(f"{label}: SHA-256 копии отличается от учебного результата.")
        if not copy.verify_checksum() or copy.read_param("Ind_Vent")[1] != [98, 103]:
            raise ValueError(f"{label}: не подтверждены КС или пороги первой ступени.")
        copies.append(copy)
    if copies[0].data != copies[1].data:
        raise ValueError("Копии отличаются друг от друга.")
    source = core.Firmware(originals["I444GI04.bin"])
    changes = {i for i, (a, b) in enumerate(zip(source.data, copies[0].data)) if a != b}
    checksum_changes = changes.intersection(copies[0]._csum_params().pos)
    if (len(changes) != 3 or len(checksum_changes) != 2
            or capabilities.inspect(source).map_count != 220
            or capabilities.inspect(copies[0]).map_count != 209):
        raise ValueError("4 · Отличия или доступность карт расходятся с заданием.")
    yield "4 · Изменены три байта, из них два в полях КС. Доступно 220 → 209 карт."
    yield "4–5 · Две отдельные копии побайтово совпали. Пороги 98 и 103 °C, КС проверены."
    yield "SHA-256 обеих копий: " + EXPECTED_COPY.upper()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--manual", type=Path, help="копия, указанная наблюдателем для ручного ввода")
    parser.add_argument("--scenario", type=Path, help="копия, указанная наблюдателем для сценария")
    args = parser.parse_args(argv)
    try:
        for line in check(args.folder, args.manual, args.scenario):
            print(line)
    except (OSError, ValueError) as exc:
        print(f"Проверка не пройдена: {exc}", file=sys.stderr)
        return 1
    print("Способ получения копий, отчёты и объяснения участника проверяет наблюдатель.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
