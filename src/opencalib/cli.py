"""Command line for checking, comparing and editing firmware.

Edits and output preparation share validation with the Tk interface.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import capabilities, checksum, core, m74, maps, markup, passport, save_preview, trust
from .compare import compare
from .handover import Handover


def _fmt_trust(entry: dict) -> str:
    t = entry.get("trust", {})
    if t.get("checked"):
        return f"проверено ({t.get('markup')}, КС {t.get('checksum')})"
    return markup.trust_description(entry)


def _show_checksum(fw) -> bool:
    """Availability of a code-derived checksum is independent of markup."""
    try:
        p = fw._csum_params()
        ok = fw.verify_checksum()
    except checksum.UnsupportedECU as error:
        print(f"КС      : не выводится из кода образа — {error}")
        return False
    if isinstance(p, checksum.PrototypeParams):
        print(p.summary(fw.data))
        print(f"Поле 0x{p.field:05X}. {p.refusal}")
        return True
    location = (f"48 блоков {p.software}; суммы и инверсии" if isinstance(p, checksum.BlockParams)
                else f"поле 0x{p.field:05X}")
    label = getattr(p, "label", "КС")
    print(f"{label}: {'СОВПАДАЕТ' if ok else 'НЕ СОВПАДАЕТ'}   ({location})")
    if getattr(p, "read_only", False):
        print(f"Профиль {p.software}: только проверка; сохранение не поддержано.")
    return True


def _show_readonly_tables(fw):
    catalog = fw.map_catalog()
    if catalog is None or not catalog.meta.get("read_only"):
        return
    if catalog.meta.get("factory_only") and fw.sha256() != catalog.meta.get("image_sha256"):
        print("Просмотр таблиц закрыт: образ не совпадает с точным заводским эталоном.")
    else:
        if notice := catalog.meta.get("notice"):
            print(notice)
        print(f"Заводских таблиц: {len(catalog.maps)}. Только просмотр (maps/map).")


def _show_thresholds(profile, data, selector=None):
    print(f"М74 · ID в образе {profile.software} · Пороги по коду, только просмотр")
    print(m74.check_scalar_profile(data)[1])
    for key in ("Ind_FuelOff", "Ind_Vent"):
        if not selector or selector.casefold() == key.casefold():
            print(f"{key}  {profile.summary(key)}")
    if selector and selector.casefold() not in ("ind_fueloff", "ind_vent"):
        print("Доступны Ind_FuelOff и Ind_Vent.")
        return 1
    return 0


def _show_prototype(data, selector=None):
    print("Предсерийный М74 · I414DA01 · только просмотр")
    for key, summary in (("Ind_FuelOff", m74.prototype_rpm_summary), ("Ind_Vent", m74.prototype_fan_summary)):
        if not selector or selector.casefold() == key.casefold():
            print(f"{key}  {summary(data)}")
            if selector:
                return 0
    if selector:
        print("Доступны Ind_FuelOff и Ind_Vent.")
        return 1
    return 0


def cmd_compare(args) -> int:
    first, second = core.Firmware.load(args.first), core.Firmware.load(args.second)
    report = compare(first, second)
    if args.report:
        Handover(bytes(first.data), bytes(second.data), (args.first, args.second)).export(args.report)
        print(f"Отчёт сохранён: {args.report}")
    for title, rows in report.sections(None if args.all_ranges else 30):
        print(title)
        for row in rows:
            print("  " + row)
        print()
    if args.cells:
        for key, pair in report.maps.items():
            print(f"{key} · изменения ячеек и осей (А → Б)")
            for cell in pair.changes:
                addr, position, a, b, delta, unit = cell.columns()
                print(f"  {addr}   {position}   {a} → {b} {unit}   Δ {delta}   "
                      f"{pair.coordinates(cell)}")
    return 0


def cmd_info(args) -> int:
    fw = core.Firmware.load(args.file)
    print(f"файл    : {args.file}")
    print(f"размер  : {len(fw)} байт")
    if notice := m74.size_notice(fw.data):
        print(notice)
    print(f"sha256  : {fw.sha256()}")

    for line in capabilities.inspect(fw).lines:
        print(line)

    ids = fw.candidates()
    thresholds = fw.m74_thresholds()
    if thresholds and not fw.sw_id:
        if fw.params():
            print(f"М74 · {thresholds.software} · доступны два параметра по коду программы")
            for prm in fw.params():
                _print_param_summary(prm, prm.read(fw.data), thresholds)
        else:
            _show_thresholds(thresholds, fw.data)
        _show_readonly_tables(fw)
        return 0 if _show_checksum(fw) else 1
    if not ids:
        if checksum.is_prototype(fw.data):
            _show_prototype(fw.data)
        else:
            print("\nРазметка недоступна: идентификатора из базы в образе нет.")
        available = _show_checksum(fw)
        _show_readonly_tables(fw)
        if available and not getattr(fw._csum_params(), "read_only", False):
            print("Доступны check/fix по коду образа; наборов правок и параметров в базе нет.")
        return 0 if available else 1
    if not fw.sw_id:
        print("Разметка недоступна. Идентификаторы не дают однозначной привязки к коду образа.")
        _show_checksum(fw)
        return 2
    if len(ids) > 1:
        print(f"\nвнимание: опознано несколько идентификаторов: {', '.join(ids)}")
        print(f"выбран канонический ID выверенного профиля КС: {fw.sw_id}")

    sw = fw.sw_id
    entry = markup.get(sw) or {}
    if not entry:
        print(f"\nПО по выверенному профилю КС: {sw}; разметка отсутствует.")
        available = _show_checksum(fw)
        if available:
            _show_readonly_tables(fw)
        return 0 if available else 1
    print(f"\nЭБУ     : {sw}   тип {entry.get('type') or '?'}")
    if entry.get("unsupported"):
        print(f"ВНИМАНИЕ : семейство не поддержано -- {entry['unsupported']}")
    print(f"разметка: {_fmt_trust(entry)}")

    # Derive checksum parameters from firmware code (docs/CHECKSUM.md).
    _show_checksum(fw)
    _show_readonly_tables(fw)

    av = fw.available()
    if av:
        print("\nнаборы в базе (сохранение этого профиля не поддержано):"
              if entry.get("unsupported") else "\nдоступные функции:")
        for key, f in av.items():
            note = f"  ОШИБКА: {f['error']}" if f.get("error") else ""
            level = entry.get("functions", {}).get(key, {}).get("trust", trust.UNVERIFIED)
            print(f"  {key:<10} {f['title']:<38} {f['edits']:>3} правок"
                  f" [{trust.LABEL.get(level, level)}]{note}")
            detail = entry.get("functions", {}).get(key, {}).get("note")
            if detail:
                print(f"             {detail}")

    ps = fw.params()
    parameter_errors = False
    if ps:
        print("\nпараметры:")
        for prm in ps:
            try:
                vals = prm.read(bytes(fw.data))
            except ValueError as error:
                print(f"  {prm.key}: НЕДОСТУПНО — {error}")
                parameter_errors = True
                continue
            _print_param_summary(prm, vals, thresholds, indent="  ")
    return 2 if parameter_errors else 0


def cmd_check(args) -> int:
    fw = core.Firmware.load(args.file)
    try:
        ok = fw.verify_checksum()
    except checksum.UnsupportedECU as e:
        print(f"{args.file}: {e}")
        return 2
    profile = fw._csum_params()
    if isinstance(profile, checksum.PrototypeParams):
        print(f"{args.file}: {profile.summary(fw.data)} {profile.refusal}")
        return 0 if ok else 1
    label = getattr(profile, "label", "КС")
    print(f"{args.file}: {label} {'СОВПАДАЕТ' if ok else 'НЕ СОВПАДАЕТ'}")
    return 0 if ok else 1


def _print_save_preview(fw, original) -> int:
    print(save_preview.prepare(fw, original).text)
    print("--dry-run: файл не записан")
    return 0


_FIX_IN_PLACE = "Без -o команда fix заменит входной файл. Для отдельной копии укажите -o ПУТЬ."


def _check_output(args, original, default=None):
    if args.output == "":
        raise ValueError("Пустой путь после -o. Укажите имя для копии.")
    destination = args.output or default
    if destination is not None:
        save_preview.check_copy(args.file, destination, original)
    return destination


def cmd_fix(args) -> int:
    fw = core.Firmware.load(args.file)
    original = bytes(fw.data)
    out = _check_output(args, original) or args.file
    if args.dry_run:
        if not args.output:
            print(_FIX_IN_PLACE)
        return _print_save_preview(fw, original)
    before = fw.verify_checksum()
    res = fw.save(out)
    print(f"КС была {'верна' if before else 'неверна'}, записана: {res['checksum']}")
    print(f"файл  : {out}")
    print(f"sha256: {res['sha256']}")
    return 0


def cmd_disable(args) -> int:
    fw = core.Firmware.load(args.file)
    if not fw.sw_id:
        print("ЭБУ не опознан -- разметка недоступна")
        return 1

    entry = markup.get(fw.sw_id) or {}
    if entry.get("trust", {}).get("checksum") == "mismatch":
        print(markup.trust_description(entry))
    detail = entry.get("functions", {}).get(args.function, {}).get("note")
    if detail:
        print(detail)
    level = entry.get("functions", {}).get(args.function, {}).get("trust", trust.UNVERIFIED)
    if level not in (trust.CHECKED, trust.VERIFIED):
        print(f"ВНИМАНИЕ: набор {args.function} для {fw.sw_id}: {trust.describe(level)}.")
        print("Проверьте результат на стенде.")
        if not args.force:
            print("Для продолжения добавьте --force")
            return 2

    try:
        edits = fw.plan(args.function)
    except KeyError as e:
        print(e)
        return 1

    print(f"{fw.sw_id}: {args.function} -- {len(edits)} правок")
    bad = fw.check(edits)
    if bad:
        print(f"\nНЕ ПРИМЕНЕНО: {len(bad)} расхождений с ожидаемым содержимым:")
        for m in bad[:10]:
            print(f"  {m}")
        if len(bad) > 10:
            print(f"  ... ещё {len(bad) - 10}")
        print("\nОбраз не соответствует разметке. Возможно, он уже правлен.")
        return 1

    original = bytes(fw.data)
    changed = fw.apply(edits)
    out = _check_output(args, original, _default_out(args.file, args.function))
    if args.dry_run:
        print(f"проверка пройдена, правки набора затрагивают байт: {changed}")
        return _print_save_preview(fw, original)

    res = fw.save(out)
    print(f"изменено байт : {changed}")
    print(f"КС            : {res['checksum']}")
    print(f"записано      : {out}")
    print(f"sha256        : {res['sha256']}")
    return 0


def _show_passport(data: bytes) -> None:
    for block, info in passport.read(data).items():
        bad = f", НЕВЕРНАЯ СУММА: {', '.join(info['bad'])}" if info["bad"] else ""
        print(f"блок 0x{block:02X}: записей {info['records']}{bad}")
        if "conflicting" in info:
            offsets = ", ".join(f"0x{o:05X}" for o in info["conflicting"])
            print(f"  записи с номером 0x{info['seq']:X} различаются: {offsets}; поля не показаны")
        if "fields" not in info:
            continue
        print(f"  запись с наибольшим номером и верной суммой: 0x{info['latest']:05X}, номер 0x{info['seq']:X}, "
              f"запрет записи через диагностику: {info['lock']}")
        for name, val in info["fields"]:
            text = "не задано" if set(val) == {0xFF} else val.decode("latin1").rstrip("\xff")
            print(f"  {name:20s}: {text}")
        print("  счётчики           : " + " ".join(f"{a}={v}" for a, v in info["counters"]))


def cmd_passport(args) -> int:
    fw = core.Firmware.load(args.file)
    original = bytes(fw.data)
    try:
        if args.eep_from:
            with open(args.eep_from, "rb") as f:
                src = f.read()
            if len(fw) < passport.EEP_START:
                raise passport.PassportError("образ обрывается до начала области EEPROM")
            passport.check_layout(src)
            ok, bad = passport.all_records_ok(src)
            if not ok and not bad:
                print(f"{args.eep_from}: в области EEPROM не найдено записей для переноса")
                return 1
            if bad:
                print(f"{args.eep_from}: в области EEPROM {len(bad)} записей с неверной суммой "
                      f"({', '.join(bad[:5])}) -- переносить такую нельзя")
                return 1
            fw.data[passport.EEP_START:passport.EEP_END] = src[passport.EEP_START:passport.EEP_END]
            print(f"область EEPROM 0x{passport.EEP_START:05X}-0x{passport.EEP_END - 1:05X} "
                  f"взята из {args.eep_from} ({ok} записей, суммы верны)")
        if not (args.vin or args.clear_eol or args.date or args.default_counters
                or args.body or args.engine):
            if args.eep_from:
                print("нечего менять: укажите --vin и/или --clear-eol")
                return 2
            _show_passport(bytes(fw.data))
            return 0
        if args.vin:
            n = passport.set_vin(fw.data, args.vin)
            label = "VIN обновлён" if args.dry_run else f"VIN {args.vin.upper()} записан"
            print(f"{label} в {n} записей паспорта, суммы записей пересчитаны")
        if args.clear_eol:
            vals = {o: b"\xff" * ln for _, ln, o, _ in passport.FIELDS if o}
            n = passport.set_fields(fw.data, vals)
            print(f"заводские поля $1A 98/A1/A2/A3 стёрты (0xFF) в {n} записях")
        if args.body:
            n = passport.set_text(fw.data, passport.BODY_OFF, args.body)
            label = "$1A 98 изменено" if args.dry_run else f"$1A 98 (номер кузова?) = {args.body}"
            print(f"{label} в {n} записях")
        if args.engine:
            n = passport.set_text(fw.data, passport.ENGINE_OFF, args.engine)
            label = "$1A A2 изменено" if args.dry_run else f"$1A A2 (номер двигателя?) = {args.engine}"
            print(f"{label} в {n} записях")
        if args.date:
            n = passport.set_date(fw.data, args.date)
            label = "Дата $1A A3 изменена" if args.dry_run else f"дата $1A A3 = {args.date}"
            print(f"{label} в {n} записях")
        if args.default_counters:
            n = passport.default_counters(fw.data)
            print(f"счётчики паспорта -- как у незаписанного паспорта (0xFF) в {n} записях")
    except passport.PassportError as e:
        print(f"НЕ ЗАПИСАНО: {e}")
        return 1
    if not fw.sw_id:
        print("ЭБУ не опознан -- КС ПЗУ проверить нельзя, файл не записан")
        return 1
    print(f"КС ПЗУ до записи: {'верна' if fw.verify_checksum() else 'НЕВЕРНА'}"
          f" (область EEPROM в неё не входит)")
    out = _check_output(args, original, _default_out(args.file, "vin"))
    if args.eep_from:
        save_preview.check_copy(args.eep_from, out, src)
    if args.dry_run:
        return _print_save_preview(fw, original)
    _show_passport(bytes(fw.data))
    res = fw.save(out)
    print(f"КС ПЗУ  : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def _default_out(path: str, suffix: str) -> str:
    base, ext = os.path.splitext(path)
    return f"{base}_{suffix}{ext or '.bin'}"


def _param_trust_label(prm) -> str:
    level = prm.trust or trust.UNVERIFIED
    return trust.LABEL.get(level, level)


def _print_param_summary(prm, vals, thresholds, indent=""):
    parts = ", ".join(f"{slot.label} {value}" for slot, value in zip(prm.slots, vals))
    print(f"{indent}{prm.key:<14} {prm.title:<26} {parts} {prm.unit} [{_param_trust_label(prm)}]")
    if prm.note:
        print(f"{indent}{'':<14} └ {prm.note}")
    if thresholds and (detail := thresholds.detail(prm.key, vals)):
        print(detail)


def cmd_rpm(args) -> int:
    fw = core.Firmware.load(args.file)
    report = m74.rpm_inspection(fw.data)
    if report is None:
        print("Разбор порогов оборотов недоступен: профиль М74 для этого файла не подтверждён.")
        return 1
    print(report)
    return 0


def cmd_get(args) -> int:
    fw = core.Firmware.load(args.file)
    thresholds = fw.m74_thresholds()
    if not fw.sw_id and not fw.params():
        if thresholds:
            return _show_thresholds(thresholds, fw.data, args.param)
        if checksum.is_prototype(fw.data):
            return _show_prototype(fw.data, args.param)
        print("ЭБУ не опознан")
        return 1
    if args.param:
        prm, vals = fw.read_param(args.param)
        for s, v in zip(prm.slots, vals):
            print(f"{prm.title} / {s.label}: {v} {prm.unit}   (0x{s.addr:05X})")
        print(f"доверие: {_param_trust_label(prm)}")
        if prm.note:
            print(f"примечание: {prm.note}")
        if thresholds and (detail := thresholds.detail(prm.key, vals)):
            print(detail)
        return 0
    parameters = fw.params()
    if not parameters:
        print(f"Для {fw.sw_id} в разметке нет скалярных параметров.")
        return 0
    data = bytes(fw.data)
    for prm in parameters:
        _print_param_summary(prm, prm.read(data), thresholds)
    return 0


def cmd_set(args) -> int:
    fw = core.Firmware.load(args.file)
    original = bytes(fw.data)
    if not fw.sw_id and not fw.params():
        if checksum.is_prototype(fw.data):
            print("Для I414DA01 доступен только просмотр Ind_FuelOff и Ind_Vent. Изменения не записаны.")
        elif fw.m74_thresholds():
            print("Пороги М74 доступны только для просмотра.", m74.check_scalar_profile(fw.data)[1])
        else:
            print("ЭБУ не опознан")
        return 1
    try:
        prm, before = fw.read_param(args.param)
    except KeyError as e:
        print(e)
        return 1

    level = prm.trust or trust.UNVERIFIED
    if trust.needs_confirm(level):
        print(f"ВНИМАНИЕ: параметр {prm.key}: {trust.describe(level)}.")
        if not args.force:
            print("Для правки непроверенного параметра добавьте --force")
            return 2

    # Values are positional. A dash leaves the corresponding slot unchanged.
    raw = args.values
    if len(raw) != len(prm.slots):
        print(f"{prm.title}: нужно {len(prm.slots)} значений "
              f"({', '.join(s.label for s in prm.slots)}), получено {len(raw)}")
        print("Чтобы не менять слот, поставьте прочерк: -")
        return 1
    vals = [None if v == "-" else int(v) for v in raw]

    try:
        changes = fw.set_param(args.param, vals)
    except ValueError as e:
        print(e)
        return 1

    if not changes:
        print("значения уже такие, менять нечего")
        return 0
    entered = [new if new != old else None for new, old in zip(vals, before)]
    for warning in prm.outside_safe(entered):
        print(f"Предупреждение: {warning}")
    for c in changes:
        print(c)
    if prm.note:
        print(f"примечание: {prm.note}")

    out = _check_output(args, original, _default_out(args.file, prm.key.lower()))
    if args.dry_run:
        return _print_save_preview(fw, original)
    res = fw.save(out)
    if notice := m74.size_notice(fw.data):
        print(notice)
    print(f"\nКС      : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def cmd_dtc(args) -> int:
    fw = core.Firmware.load(args.file)
    lay, mons = fw.monitors()
    if not lay:
        print("раскладка мониторов в этом образе не найдена")
        return 1

    if lay.trust != trust.VERIFIED:
        print(f"ВНИМАНИЕ: раскладка найдена структурно ({trust.describe(lay.trust)}).")
        print("Адреса правдоподобны, но что именно гасится -- не проверено.\n")

    if not (args.off or args.on):
        shown = [m for m in mons if not args.only_off or not m.enabled]
        print(f"мониторов с кодами: {len(mons)}"
              f"{f', показано {len(shown)}' if len(shown) != len(mons) else ''}\n")
        for m in shown:
            print(" ", m)
        off = [m for m in mons if not m.enabled]
        print(f"\nотключено: {len(off)} из {len(mons)}")
        return 0

    if lay.trust != trust.VERIFIED and not args.force:
        print("Для правки по непроверенной раскладке добавьте --force")
        return 2

    enable = bool(args.on)
    code = args.on or args.off
    original = bytes(fw.data)
    try:
        changed = fw.set_monitor(code, enable, args.value)
    except KeyError as e:
        print(e)
        return 1

    if not changed:
        print(f"{code}: состояние уже такое, менять нечего")
        return 0

    for m, old, new in changed:
        what = "включён" if new else "ОТКЛЮЧЁН"
        print(f"{', '.join(m.names)} (idx {m.index}, 0x{m.addr:05X}): "
              f"{old} -> {new}  {what}")
    if enable and args.value is None:
        print("\nзначение выбрано как самое частое среди активных мониторов --"
              " исходное после обнуления не восстановить")

    out = _check_output(args, original, _default_out(args.file, code.lower()))
    if args.dry_run:
        return _print_save_preview(fw, original)
    res = fw.save(out)
    print(f"\nКС      : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def cmd_raw(args) -> int:
    fw = core.Firmware.load(args.file)
    if args.value is None and (args.expect is not None or args.output or args.dry_run):
        raise ValueError("Для --expect, -o и --dry-run укажите адрес и замену.")
    if args.addr is not None:
        addr = int(args.addr, 0)
        if not 0 <= addr < len(fw):
            raise ValueError(f"адрес {addr} вне образа размером {len(fw)}")
        if args.value is None:
            print("\n".join(fw.inspect_raw(addr)))
            return 0
    groups = fw.raw_groups()
    if not groups:
        print("сырых групп для этого ЭБУ нет")
        return 1

    if args.addr is None:
        print(f"{trust.MARK[trust.UNKNOWN]} {trust.describe(trust.UNKNOWN)}\n")
        incomplete = False
        for key, g in groups.items():
            vals = g["values"]
            unavailable = g.get("unavailable", [])
            head = ", ".join(f"0x{a:05X}={v:02X}" for a, v in vals[:6])
            more = f"  ... ещё {len(vals) - 6}" if len(vals) > 6 else ""
            print(f"{key:<14} {g['title']:<28} {len(vals) + len(unavailable):>3} адр.")
            print(f"    {head}{more}")
            if unavailable:
                incomplete = True
                print("    НЕДОСТУПНО: " + ", ".join(hex(a) for a in unavailable)
                      + f" — вне образа размером {len(fw)}")
        return 2 if incomplete else 0

    known = {a for g in groups.values() for a, _ in g["values"]}
    if addr not in known and not args.force:
        print(f"0x{addr:05X} не входит ни в одну известную группу.")
        print("Прямая запись по произвольному адресу -- только с --force")
        return 2

    if not args.force:
        print("Группа с неустановленным назначением: что изменится -- неизвестно.")
        print("Для записи добавьте --force")
        return 2

    original = bytes(fw.data)
    try:
        if args.expect is None:
            raise ValueError("Для правки укажите --expect с ожидаемым текущим байтом.")
        plan = fw.preview_raw(addr, int(args.value, 0), int(args.expect, 0), original=original)
        for line in plan.lines:
            print(line)
        if plan.blockers:
            return 1
        old = plan.apply(fw)
    except (ValueError, core.ApplyError) as e:
        print(e)
        return 1
    print(f"0x{addr:05X}: {old:02X} -> {fw.data[addr]:02X}")

    out = _check_output(args, original, _default_out(args.file, f"poke{addr:05X}"))
    if args.dry_run:
        return _print_save_preview(fw, original)
    res = fw.save(out)
    print(f"\nКС      : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def _maps_or_none(fw):
    cat = fw.map_catalog()
    if not cat:
        print(fw.map_notice())
    else:
        data = bytes(fw.data)
        bad = [p for m in cat.maps for p in m.read_problems(data)]
        if bad:
            print("Просмотр таблиц закрыт: " + "; ".join(dict.fromkeys(bad)))
            return None
        if notice := cat.meta.get("notice"):
            print(notice)
        if cat.factory_only_missing:
            print(f"Дополнительные заводские карты ({cat.factory_only_missing}) доступны в точном заводском образе.")
    return cat


def _print_map_fields(m, data, offset, fields):
    coordinates = {"x": m.x.read(data)}
    if m.y:
        coordinates["y"] = m.y.read(data)
    cells = m.read(data) if any(part == "data" for part, _ in fields) else ()
    for part, i in fields:
        if part == "data":
            start, width, value = m.data + i * m.width, m.width, cells[i]
            if m.y:
                r, c = divmod(i, m.cols)
                position = f"строка {r + 1}, столбец {c + 1}"
                axes = (("x", r), ("y", c))
            else:
                position = f"строка {i + 1}"
                axes = (("x", i),)
        else:
            axis = m.axis(part)
            start, width, value = axis.addr + i * axis.width, axis.width, coordinates[part][i]
            position = f"ось {part.upper()}, узел {i + 1}"
            axes = ((part, i),)
        location = " · ".join(f"{name.upper()} = {m.coordinate(name, coordinates[name][index])}"
                              for name, index in axes)
        print(f"    начало 0x{start:05X} · байт {offset - start + 1} из {width} · {position} · "
              f"значение {value} · {location}")


def cmd_maps(args) -> int:
    span = None
    is_range = False
    if args.at is not None:
        span = maps.file_span(args.at)
        is_range = "-" in args.at
        if span is None:
            print("--at: укажите смещение или диапазон по возрастанию, например @0x00087B31-0x00087B34.")
            return 2
    query = args.search.strip() if args.search is not None else None
    if query == "":
        print("--search: введите название, код или адрес карты.")
        return 2
    if query and query.startswith("@"):
        requested = maps.file_span(query)
        if requested is None:
            print("--search: после @ укажите файловое смещение или диапазон по возрастанию.")
            return 2
        if span is not None and span != requested:
            print("--at и --search указывают на разные байты файла.")
            return 2
        is_range = is_range or "-" in query
        span, query = requested, None
    fw = core.Firmware.load(args.file)
    if span and span[1] >= len(fw):
        option = "--at" if args.at is not None else "--search"
        print(f"{option}: 0x{span[1]:05X} вне файла размером {len(fw)} байт.")
        return 2
    offset = span[0] if span else None
    cat = _maps_or_none(fw)
    if not cat:
        return 1
    data = bytes(fw.data)
    rows = [m for m in cat.maps if not args.kind or m.kind == args.kind.upper()]
    if args.unnamed:
        rows = [m for m in rows if not m.name]
    if args.changed:
        rows = [m for m in rows if m.diff_stock(data)]
    search_hits = {}
    if query:
        search_hits = maps.search_maps(rows, query)
        rows = [m for m in rows if m.id in search_hits]
        if not rows and offset is None:
            print("Среди карт с выбранными фильтрами нет совпадений по запросу.")
    if is_range:
        hits = {m.id: hit for m in rows if (hit := m.range_hit(*span))}
        rows = [m for m in rows if m.id in hits]
        print(f"Файловый диапазон 0x{offset:05X}–0x{span[1]:05X} включительно")
        if not rows:
            print("Среди карт с выбранными фильтрами в диапазоне нет ячейки или узла оси.")
    elif offset is not None:
        hits = {m.id: fields for m in rows if (fields := m.fields_at(offset))}
        rows = [m for m in rows if m.id in hits]
        print(f"Файловое смещение 0x{offset:05X}")
        if not rows:
            print("Среди карт с выбранными фильтрами нет ячейки или узла оси по этому смещению.")
    print(f"Каталог {cat.sw_id} · всего карт {len(cat.maps)} · структура -- "
          f"{trust.describe(trust.worst(m.trust for m in cat.maps))}")
    if not cat.meta.get("complete", True):
        print("каталог неполон: карты, читаемые неразобранным кодом, в него не попали")
    print()
    for m in rows:
        shape = "×".join(map(str, m.shape))
        diff = m.diff_stock(data)
        bad = " ТОЛЬКО ПРОСМОТР" if m.read_only else " ЗАКРЫТА" if m.problems(data, cat.dpp) else ""
        name = m.title if m.name else "Назначение не установлено"
        if m.factory_match:
            axes = "Оси" if m.y else "Ось"
            name += f" · {axes} и ячейки как у {m.factory_match} в I444GI04"
        print(f" {trust.MARK.get(m.purpose_trust, '?'):<2} {m.id}  {m.kind} {shape:<6} "
              f"{m.dtype:<3}  {name:<46}"
              f"{f'  отличий от стока {diff}' if diff else ''}{bad}")
        if is_range:
            count, (part, index, byte) = hits[m.id]
            print(f"    Затронуто полей: {count} · первое поле")
            _print_map_fields(m, data, byte, [(part, index)])
        elif offset is not None:
            _print_map_fields(m, data, offset, hits[m.id])
        elif search_hits.get(m.id):
            _print_map_fields(m, data, maps.file_offset(query), search_hits[m.id])
    print(f"\nпоказано: {len(rows)}.  Метка показывает доверие к назначению. "
          f"'{trust.MARK[trust.UNKNOWN]}' = {trust.LABEL[trust.UNKNOWN]}")
    return 0


def _parse_range(s: str, n: int):
    if not s:
        raise ValueError("пропущен индекс; для всего диапазона укажите *")
    if s == "*":
        return range(n)
    if "-" in s:
        a, b = s.split("-", 1)
        lo, hi = int(a), int(b)
    else:
        lo = hi = int(s)
    if not (0 <= lo <= hi < n):
        raise ValueError(f"диапазон {s} вне 0..{n - 1}")
    return range(lo, hi + 1)


def _parse_specs(specs, current, dims):
    """Parse 'R,C=V', 'R,C+=N' or 'R,C-=N' ('I=V' for curves and axes).

    R, C and I accept a number, a range such as 3-5 or '*'.
    Return a mapping from index to value.
    """
    out = {}
    for spec in specs:
        for op in ("+=", "-=", "="):
            if op in spec:
                where, val = spec.split(op, 1)
                break
        else:
            raise ValueError(f"{spec!r}: ожидалось ГДЕ=ЗНАЧЕНИЕ, ГДЕ+=N или ГДЕ-=N")
        parts = where.split(",")
        if len(parts) != len(dims):
            raise ValueError(f"{spec!r}: нужно {len(dims)} индекс(а) через запятую")
        idx = [i for i in _parse_range(parts[0].strip(), dims[0])]
        if len(dims) == 2:
            cols = list(_parse_range(parts[1].strip(), dims[1]))
            idx = [r * dims[1] + c for r in idx for c in cols]
        v = int(val, 0)
        for i in idx:
            base = out.get(i, current[i])
            out[i] = v if op == "=" else base + (v if op == "+=" else -v)
    return out


def _print_map(m, data: bytes, show: str):
    """show: 'cur' | 'stock' | 'diff'."""
    cur = m.read(data)
    vals = {"cur": cur, "stock": m.stock,
            "diff": [a - b for a, b in zip(cur, m.stock)]}[show]
    xs = m.x.stock if show == "stock" else m.x.read(data)
    ys = None
    if m.y:
        ys = m.y.stock if show == "stock" else m.y.read(data)
    w = max(6, max(len(str(v)) for v in vals + xs + (ys or [])) + 1)
    cols = m.cols
    if m.kind == "2D":
        print(f"строки -- ось X 0x{m.x.addr:05X} [{m.x.unit or '?'}], "
              f"столбцы -- ось Y 0x{m.y.addr:05X} [{m.y.unit or '?'}]")
        converted = m.temperature_x or m.throttle_x or m.x.projection_label
        x_unit = m.x.projection_label or ("X %" if m.throttle_x else "X °C")
        extra_width = max(w, len(x_unit) + 1) if converted else 0
        prefix = w + 3 + extra_width
        prefix = max(prefix, len(m.y.projection_label) + 1)
        heading = f"{'X код':>{w}}{x_unit:>{extra_width}}" if converted else ""
        print(heading.ljust(prefix) + "".join(f"{v:>{w}}" for v in ys))
        if m.throttle_y:
            print("Y %".ljust(prefix) + "".join(f"{v * 100 / 255:>{w}.1f}" for v in ys))
        elif m.temperature_y:
            print(("Впуск °C" if m.intake_y else "ОЖ °C").ljust(prefix) + "".join(f"{v - 40:>{w}}" for v in ys))
        elif m.y.projection_label:
            print(m.y.projection_label.ljust(prefix) + "".join(m.y.projection_display(v).rjust(w) for v in ys))
        print(" " * prefix + "-" * (w * cols))
        for r in range(m.shape[0]):
            row = vals[r * cols:(r + 1) * cols]
            mark = ["*" if cur[r * cols + c] != m.stock[r * cols + c] else " "
                    for c in range(cols)]
            converted_x = f"{xs[r] - 40:>{w}}" if m.temperature_x else ""
            if m.throttle_x:
                converted_x = f"{xs[r] * 100 / 255:>{w}.1f}"
            if m.x.projection_label:
                converted_x = m.x.projection_display(xs[r]).rjust(extra_width)
            print(f"{xs[r]:>{prefix - 3 - extra_width}}{converted_x} | " + "".join(
                f"{v:>{w - 1}}{k}" for v, k in zip(row, mark)))
    else:
        print(f"ось 0x{m.x.addr:05X} [{m.x.unit or '?'}]")
        projected = [m.x.projection_display(v) for v in xs] if m.x.projection_label else []
        if projected:
            w = max(w, 7, max(map(len, projected)) + 1)
        row_label_width = max(4, len(m.x.projection_label))
        print(f"{'  X ':<{row_label_width}}: " + "".join(f"{v:>{w}}" for v in xs))
        if projected:
            print(m.x.projection_label + ": " + "".join(v.rjust(w) for v in projected))
        if m.temperature_x:
            print("  °C: " + "".join(f"{v - 40:>{w}}" for v in xs))
            signal = "Температура воздуха на впуске." if m.intake_x else "Температура ОЖ."
            if m.intake_x and m.coolant_x:
                signal = "Температура ОЖ или воздуха на впуске."
            print("      " + signal + ("" if m.read_only else " Для --set-x используйте коды строки X."))
        print(f"{'  Z ':<{row_label_width}}: " + "".join(
            f"{v:>{w - 1}}{'*' if a != b else ' '}" for v, a, b in zip(vals, cur, m.stock)))
        if m.output_scale and show != "diff":
            print(f"{m.output_scale:>4}: " + "".join(f"{m.display_value(v):>{w - 1}} " for v in vals))
        peer = m.curve_peer
        if peer and show != "diff":
            other = peer.stock if show == "stock" else peer.read(data)
            print("  Z2: " + "".join(f"{v:>{w - 1}} " for v in other))
            print(f"Z2 — альтернативная кривая {peer.id}.")
            if m.rpm_peer:
                print("Обе задают базовые обороты до поправок. "
                      "Связь с конкретным режимом ХХ остаётся гипотезой.")
                if summary := m.rpm_summary(data, stock=show == "stock"):
                    print(summary)
    for ax in (m.x, m.y):
        if ax and ax.read(data) != ax.stock:
            print(f"ось {ax.name.upper()} отличается от стока: {ax.stock}")


def cmd_map(args) -> int:
    edits = {"data": args.set, "x": args.set_x, "y": args.set_y}
    if args.stock and args.diff:
        print("Выберите один вид таблицы: --stock или --diff.")
        return 2
    if (args.stock or args.diff) and any(edits.values()):
        print("Для правки карты уберите параметры просмотра --stock и --diff.")
        return 2
    fw = core.Firmware.load(args.file)
    cat = _maps_or_none(fw)
    if not cat:
        return 1
    try:
        m = fw.find_map(args.map)
    except KeyError as e:
        print(e.args[0])
        return 1
    data = bytes(fw.data)
    print(f"{m.title}   {m.kind} {'×'.join(map(str, m.shape))} {m.dtype}"
          f"{f' [{m.unit}]' if m.unit else ''}")
    print(f"данные 0x{m.data:05X}, дескриптор {m.descriptor_label}, интерполятор {m.interp_label}, "
          f"читается из {', '.join(m.callers)}")
    print(f"структура: {trust.describe(m.trust)}")
    if m.traced_role:
        print("Роль в расчёте прослежена по коду. Влияние на двигатель не проверено.")
    else:
        print(f"назначение: {trust.describe(m.purpose_trust)}")
    if m.note:
        print(m.note)
    for ax in (m.x, m.y):
        if ax and m.shared[ax.name]:
            print(f"ось {ax.name.upper()} общая · другие карты ({len(m.shared[ax.name])}) — "
                  + ", ".join(o.id for o in m.shared[ax.name]))
    for other, reason in cat.related(m):
        # Unnamed peers sharing only an axis are already listed above.
        if other.name or not any(ax and ax.addr == peer.addr for ax in (m.x, m.y)
                                 for peer in (other.x, other.y) if peer):
            label = other.title if other.name else other.kind
            if other.id not in label:
                label = f"{other.id} · {label}"
            print(f"  {label} · {reason}")
    bad = fw.map_problems(m)
    for b in bad:
        print(b if m.read_only else f"ЗАКРЫТА: {b}")
    print()

    if not any(edits.values()):
        _print_map(m, data, "stock" if args.stock else "diff" if args.diff else "cur")
        print("\n'*' -- отличается от заводского образа")
        return 0

    if bad:
        print("Правка этой карты закрыта по причинам выше.")
        return 1
    if maps.needs_confirm(m) and not args.force:
        print(f"Назначение карты: {trust.LABEL.get(m.purpose_trust)}. "
              "Что изменится в работе мотора -- не установлено.")
        print("Для записи добавьте --force")
        return 2

    changes, plan = [], {}
    try:
        for part, specs in edits.items():
            if not specs:
                continue
            if part == "data":
                dims = list(m.shape)
                current = m.read(bytes(fw.data))
            else:
                ax = m.axis(part)
                if ax is None:
                    print(f"у карты нет оси {part.upper()}")
                    return 1
                dims = [ax.n]
                current = ax.read(bytes(fw.data))
                if m.shared[part]:
                    changes.append(f"ВНИМАНИЕ: ось {part.upper()} общая, изменится и у "
                                   + ", ".join(o.id for o in m.shared[part]))
            plan[part] = _parse_specs(specs, current, dims)
        if args.dry_run:
            impact = fw.preview_map(m, plan)
        changes += fw.set_map(m, plan)
    except ValueError as e:
        print(e)
        return 1

    if not [c for c in changes if not c.startswith("ВНИМАНИЕ")]:
        print("значения уже такие, менять нечего")
        return 0
    for c in changes:
        print(c)
    out = _check_output(args, data, _default_out(args.file, f"map{m.data:05X}"))
    if args.dry_run:
        print("Затронутые карты и поля:")
        for line in maps.impact_lines(impact):
            print(" ", line)
        return _print_save_preview(fw, data)
    res = fw.save(out)
    print(f"\nКС      : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def cmd_db(args) -> int:
    db = markup.load()
    m = db.get("_meta", {})
    print(f"ЭБУ в базе    : {m.get('ecu_total')}")
    print(f"из них сверено: {m.get('ecu_checked')} с заводскими образами")
    print(f"частично сверено: {m.get('ecu_partial', 0)}; доверие отдельных наборов и параметров различается")
    print()
    rows = [(k, v) for k, v in db.items() if not k.startswith("_")]
    if args.type:
        rows = [(k, v) for k, v in rows if args.type.lower() in (v.get("type") or "").lower()]
    for k, v in sorted(rows):
        if v.get("unsupported"):
            print(f" ✗ {k:<12} {v.get('type') or '?':<6} НЕ ПОДДЕРЖАНО: {v['unsupported']}")
            continue
        t = v.get("trust", {})
        mark = "+" if t.get("checked") else "~" if t.get("partial") else " "
        funcs = ",".join(v.get("functions", {}).keys())
        print(f" {mark} {k:<12} {v.get('type') or '?':<6} {funcs}")
    print()
    print(" '+' = разметка сверена с заводским образом, '~' = частично сверено, '✗' = семейство не поддержано")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="opencalib",
        description="Редактор калибровок ЭБУ: разметка, безопасные правки, пересчёт КС",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info", help="опознать образ и показать доступное")
    p.add_argument("file")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("compare", help="сравнить два файла по параметрам, картам и адресам")
    p.add_argument("first", help="А, исходный файл")
    p.add_argument("second", help="Б, сравниваемый файл")
    p.add_argument("--all-ranges", action="store_true", help="перечислить все участки без привязки")
    p.add_argument("--report", metavar="FILE", help="сохранить отчёт без путей со всеми диапазонами без привязки")
    p.add_argument("--cells", action="store_true", help="вывести каждое изменение в картах и осях")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("check", help="проверить контрольную сумму")
    p.add_argument("file")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("fix", help="пересчитать КС (без -o заменяет входной файл)",
                       description=_FIX_IN_PLACE)
    p.add_argument("file")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true", help="показать результат пересчёта без записи")
    p.set_defaults(func=cmd_fix)

    p = sub.add_parser("disable", help="отключить функцию по разметке")
    p.add_argument("file")
    p.add_argument("function", help="dk1 | dk2 | misfire | adsorber")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true", help="только проверить, не записывать")
    p.add_argument("--force", action="store_true", help="применить непроверенную разметку")
    p.set_defaults(func=cmd_disable)

    p = sub.add_parser("rpm", help="разобрать порог отсечки и предел регулятора М74")
    p.add_argument("file")
    p.set_defaults(func=cmd_rpm)

    p = sub.add_parser("get", help="показать значения параметров")
    p.add_argument("file")
    p.add_argument("param", nargs="?", help="Ind_FuelOff | Ind_Vent")
    p.set_defaults(func=cmd_get)

    p = sub.add_parser("set", help="задать значение параметра")
    p.add_argument("file")
    p.add_argument("param", help="Ind_FuelOff | Ind_Vent")
    p.add_argument("values", nargs="+", help="значения по слотам, '-' чтобы не менять")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true", help="разрешить правку непроверенного параметра")
    p.set_defaults(func=cmd_set)

    p = sub.add_parser("dtc", help="мониторы диагностики: список и правка")
    p.add_argument("file")
    p.add_argument("--off", metavar="КОД", help="отключить монитор (P0422)")
    p.add_argument("--on", metavar="КОД", help="включить монитор обратно")
    p.add_argument("--value", type=int, help="значение при включении")
    p.add_argument("--only-off", action="store_true", help="показать только отключённые")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_dtc)

    p = sub.add_parser("raw", help="экспертные группы, просмотр байта и его привязок")
    p.add_argument("file")
    p.add_argument("addr", nargs="?", help="адрес (0x89502) для чтения или записи")
    p.add_argument("value", nargs="?", help="новое значение байта")
    p.add_argument("--expect", help="ожидаемый текущий байт (например, 0x04)")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_raw)

    p = sub.add_parser("maps", help="каталог калибровочных карт")
    p.add_argument("file")
    p.add_argument("--search", metavar="TEXT", help="как в GUI: название, код, адрес, @смещение или @0xSTART-0xEND")
    p.add_argument("--at", metavar="HEX", help="ячейки и узлы осей по смещению или диапазону @0xSTART-0xEND включительно")
    p.add_argument("--kind", choices=["1d", "2d", "1D", "2D"], help="только 1D или 2D")
    p.add_argument("--changed", action="store_true", help="только отличающиеся от стока")
    p.add_argument("--unnamed", action="store_true", help="только карты без установленного назначения")
    p.set_defaults(func=cmd_maps)

    p = sub.add_parser("map", help="показать или править карту",
                       description="ГДЕ: 'R,C' для 2D, 'I' для 1D и осей; R, C, I -- число, "
                                   "диапазон 3-5 или '*'. =V задаёт, +=N/-=N сдвигает. "
                                   "Пример: --set '*,12-15+=2'")
    p.add_argument("file")
    p.add_argument("map", help="адрес данных (0x87226) или часть названия")
    p.add_argument("--stock", action="store_true", help="показать заводские значения")
    p.add_argument("--diff", action="store_true", help="показать разницу со стоком")
    p.add_argument("--set", action="append", metavar="ГДЕ=V", help="ячейки данных")
    p.add_argument("--set-x", action="append", metavar="I=V", help="точки оси X")
    p.add_argument("--set-y", action="append", metavar="I=V", help="точки оси Y")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true", help="править карту без установленного назначения")
    p.set_defaults(func=cmd_map)

    p = sub.add_parser("passport", help="паспорт блока в EEPROM: VIN и заводские поля")
    p.add_argument("file")
    p.add_argument("--vin", help="записать VIN во все записи паспорта")
    p.add_argument("--eep-from", metavar="ДАМП",
                   help="взять область EEPROM 0xC0000-0xCFFFF из дампа этого блока")
    p.add_argument("--clear-eol", action="store_true",
                   help="стереть заводские поля $1A 98/A1/A2/A3")
    p.add_argument("--body", metavar="7 ЗНАКОВ", help="$1A 98, по гипотезе номер кузова (после --clear-eol)")
    p.add_argument("--engine", metavar="7 ЗНАКОВ", help="$1A A2, по гипотезе номер двигателя (после --clear-eol)")
    p.add_argument("--date", metavar="ДД-ММ-ГГГГ", help="дата $1A A3 (после --clear-eol)")
    p.add_argument("--default-counters", action="store_true",
                   help="счётчики паспорта -- как у незаписанного паспорта (0xFF)")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_passport)

    p = sub.add_parser("db", help="список ЭБУ в базе")
    p.add_argument("--type", help="фильтр по типу (М74, 797+, М73)")
    p.set_defaults(func=cmd_db)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as e:
        print(f"файл не найден: {e.filename or e}")
        return 2
    except OSError as e:
        print(f"ошибка чтения или записи файла: {e}")
        return 2
    except core.ApplyError as e:
        print(str(e))
        return 1
    except (checksum.UnsupportedECU, ValueError, KeyError) as e:
        print(f"ОШИБКА: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
