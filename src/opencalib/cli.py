"""Командная строка opencalib.

Интерфейс намеренно узкий: показать, что за образ и что с ним можно сделать;
применить одну функцию; пересчитать сумму. Всё остальное -- в GUI, который
работает через этот же движок, чтобы кнопка не разошлась с терминалом.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import checksum, core, maps, markup, passport, trust


def _fmt_trust(entry: dict) -> str:
    t = entry.get("trust", {})
    if t.get("checked"):
        return f"проверено ({t.get('markup')}, КС {t.get('checksum')})"
    return "НЕ ПРОВЕРЕНО"


def cmd_info(args) -> int:
    fw = core.Firmware.load(args.file)
    print(f"файл    : {args.file}")
    print(f"размер  : {len(fw)} байт")
    print(f"sha256  : {fw.sha256()}")

    ids = fw.candidates()
    if not ids:
        print("\nЭБУ не опознан: идентификатора из базы в образе нет.")
        print("Разметка недоступна, пересчёт КС невозможен.")
        return 1
    if len(ids) > 1:
        print(f"\nвнимание: опознано несколько идентификаторов: {', '.join(ids)}")
        print("взят первый; если он неверен, укажите нужный вручную")

    sw = fw.sw_id
    entry = markup.get(sw) or {}
    print(f"\nЭБУ     : {sw}   тип {entry.get('type') or '?'}")
    if entry.get("unsupported"):
        print(f"ВНИМАНИЕ : семейство не поддержано -- {entry['unsupported']}")
    print(f"разметка: {_fmt_trust(entry)}")

    # КС выводится из кода образа, а не из разметки (docs/CHECKSUM.md).
    try:
        p = fw._csum_params()
        ok = fw.verify_checksum()
        print(f"КС      : {'СОВПАДАЕТ' if ok else 'НЕ СОВПАДАЕТ'}"
              f"   (поле 0x{p.field:05X})")
    except checksum.UnsupportedECU as e:
        print(f"КС      : не выводится из кода образа -- {e}")

    av = fw.available()
    if av:
        print("\nдоступные функции:")
        for key, f in av.items():
            note = f"  ОШИБКА: {f['error']}" if f.get("error") else ""
            print(f"  {key:<10} {f['title']:<38} {f['edits']:>3} правок{note}")

    ps = fw.params()
    if ps:
        print("\nпараметры:")
        for prm in ps:
            vals = prm.read(bytes(fw.data))
            parts = ", ".join(
                f"{s.label} {v}" for s, v in zip(prm.slots, vals)
            )
            print(f"  {prm.key:<14} {prm.title:<26} {parts} {prm.unit}")
            if prm.note:
                print(f"  {'':<14} └ {prm.note}")
    return 0


def cmd_check(args) -> int:
    fw = core.Firmware.load(args.file)
    if not fw.sw_id:
        print("ЭБУ не опознан -- проверить КС нельзя")
        return 1
    try:
        ok = fw.verify_checksum()
    except checksum.UnsupportedECU as e:
        print(f"{args.file}: {e}")
        return 2
    print(f"{args.file}: {'КС СОВПАДАЕТ' if ok else 'КС НЕ СОВПАДАЕТ'}")
    return 0 if ok else 1


def cmd_fix(args) -> int:
    fw = core.Firmware.load(args.file)
    out = args.output or args.file
    if not fw.sw_id:
        print("ЭБУ не опознан -- пересчитать КС нельзя")
        return 1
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
    if not entry.get("trust", {}).get("checked"):
        print(f"ВНИМАНИЕ: разметка для {fw.sw_id} не проверена на заводском образе.")
        print("Значения взяты на веру. Проверьте результат на стенде.")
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

    changed = fw.apply(edits)
    if args.dry_run:
        print(f"проверка пройдена, изменилось бы байт: {changed} (--dry-run, файл не записан)")
        return 0

    out = args.output or _default_out(args.file, args.function)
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
        if "fields" not in info:
            continue
        print(f"  последняя: 0x{info['latest']:05X}, номер 0x{info['seq']:X}, "
              f"запрет записи через диагностику: {info['lock']}")
        for name, val in info["fields"]:
            text = "не задано" if set(val) == {0xFF} else val.decode("latin1").rstrip("\xff")
            print(f"  {name:20s}: {text}")
        print("  счётчики           : " + " ".join(f"{a}={v}" for a, v in info["counters"]))


def cmd_passport(args) -> int:
    fw = core.Firmware.load(args.file)
    try:
        if args.eep_from:
            with open(args.eep_from, "rb") as f:
                src = f.read()
            ok, bad = passport.all_records_ok(src)
            if bad or not ok:
                print(f"{args.eep_from}: в области EEPROM {len(bad)} записей с неверной суммой "
                      f"({', '.join(bad[:5])}) -- переносить такую нельзя")
                return 1
            passport.check_layout(src)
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
            print(f"VIN {args.vin.upper()} записан в {n} записей паспорта, суммы записей пересчитаны")
        if args.clear_eol:
            vals = {o: b"\xff" * ln for _, ln, o, _ in passport.FIELDS if o}
            n = passport.set_fields(fw.data, vals)
            print(f"заводские поля $1A 98/A1/A2/A3 стёрты (0xFF) в {n} записях")
        if args.body:
            n = passport.set_text(fw.data, passport.BODY_OFF, args.body)
            print(f"$1A 98 (номер кузова?) = {args.body} в {n} записях")
        if args.engine:
            n = passport.set_text(fw.data, passport.ENGINE_OFF, args.engine)
            print(f"$1A A2 (номер двигателя?) = {args.engine} в {n} записях")
        if args.date:
            n = passport.set_date(fw.data, args.date)
            print(f"дата $1A A3 = {args.date} в {n} записях")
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
    _show_passport(bytes(fw.data))
    if args.dry_run:
        print("--dry-run: файл не записан")
        return 0
    out = args.output or _default_out(args.file, "vin")
    res = fw.save(out)
    print(f"КС ПЗУ  : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def _default_out(path: str, suffix: str) -> str:
    base, ext = os.path.splitext(path)
    return f"{base}_{suffix}{ext or '.bin'}"


def cmd_get(args) -> int:
    fw = core.Firmware.load(args.file)
    if not fw.sw_id:
        print("ЭБУ не опознан")
        return 1
    if args.param:
        prm, vals = fw.read_param(args.param)
        for s, v in zip(prm.slots, vals):
            print(f"{prm.title} / {s.label}: {v} {prm.unit}   (0x{s.addr:05X})")
        if prm.note:
            print(f"примечание: {prm.note}")
        return 0
    for prm in fw.params():
        vals = prm.read(bytes(fw.data))
        parts = ", ".join(f"{s.label} {v}" for s, v in zip(prm.slots, vals))
        print(f"{prm.key:<14} {prm.title:<26} {parts} {prm.unit}")
    return 0


def cmd_set(args) -> int:
    fw = core.Firmware.load(args.file)
    if not fw.sw_id:
        print("ЭБУ не опознан")
        return 1
    try:
        prm, before = fw.read_param(args.param)
    except KeyError as e:
        print(e)
        return 1

    # Значения позиционные, по числу слотов. Пропуск -- прочерк.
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
    for c in changes:
        print(c)
    if prm.note:
        print(f"примечание: {prm.note}")

    if args.dry_run:
        print("\n--dry-run: файл не записан")
        return 0
    out = args.output or _default_out(args.file, prm.key.lower())
    res = fw.save(out)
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

    if args.dry_run:
        print("\n--dry-run: файл не записан")
        return 0
    out = args.output or _default_out(args.file, code.lower())
    res = fw.save(out)
    print(f"\nКС      : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def cmd_raw(args) -> int:
    fw = core.Firmware.load(args.file)
    groups = fw.raw_groups()
    if not groups:
        print("сырых групп для этого ЭБУ нет")
        return 1

    if args.addr is None:
        print(f"{trust.MARK[trust.UNKNOWN]} {trust.describe(trust.UNKNOWN)}\n")
        for key, g in groups.items():
            vals = g["values"]
            head = ", ".join(f"0x{a:05X}={v:02X}" for a, v in vals[:6])
            more = f"  ... ещё {len(vals) - 6}" if len(vals) > 6 else ""
            print(f"{key:<14} {g['title']:<28} {len(vals):>3} адр.")
            print(f"    {head}{more}")
        return 0

    addr = int(args.addr, 0)
    known = {a for g in groups.values() for a, _ in g["values"]}
    if addr not in known and not args.force:
        print(f"0x{addr:05X} не входит ни в одну известную группу.")
        print("Прямая запись по произвольному адресу -- только с --force")
        return 2

    if args.value is None:
        print(f"0x{addr:05X} = {fw.data[addr]:02X}")
        return 0

    if not args.force:
        print("Группа с неустановленным назначением: что изменится -- неизвестно.")
        print("Для записи добавьте --force")
        return 2

    try:
        old = fw.poke(addr, int(args.value, 0))
    except (ValueError, core.ApplyError) as e:
        print(e)
        return 1
    print(f"0x{addr:05X}: {old:02X} -> {fw.data[addr]:02X}")

    if args.dry_run:
        print("\n--dry-run: файл не записан")
        return 0
    out = args.output or _default_out(args.file, f"poke{addr:05X}")
    res = fw.save(out)
    print(f"\nКС      : {res['checksum']}")
    print(f"записано: {out}")
    print(f"sha256  : {res['sha256']}")
    return 0


def _maps_or_none(fw):
    if not fw.sw_id:
        print("ЭБУ не опознан")
        return None
    cat = fw.map_catalog()
    if not cat:
        print(f"для {fw.sw_id} каталога карт нет")
    return cat


def cmd_maps(args) -> int:
    fw = core.Firmware.load(args.file)
    cat = _maps_or_none(fw)
    if not cat:
        return 1
    data = bytes(fw.data)
    rows = [m for m in cat.maps if not args.kind or m.kind == args.kind.upper()]
    if args.changed:
        rows = [m for m in rows if m.diff_stock(data)]
    print(f"каталог {cat.sw_id}: {len(cat.maps)} карт, структура -- "
          f"{trust.describe(trust.VERIFIED)}")
    if not cat.meta.get("complete", True):
        print("каталог неполон: карты, читаемые неразобранным кодом, в него не попали")
    print()
    for m in rows:
        shape = "×".join(map(str, m.shape))
        diff = m.diff_stock(data)
        bad = " ЗАКРЫТА" if fw.map_problems(m) else ""
        print(f" {trust.MARK.get(m.purpose_trust, '?'):<2} {m.id}  {m.kind} {shape:<6} "
              f"{m.dtype:<3}  {m.name or '':<46}"
              f"{f'  отличий от стока {diff}' if diff else ''}{bad}")
    print(f"\nпоказано: {len(rows)}.  пометка -- доверие к назначению; "
          f"'{trust.MARK[trust.UNKNOWN]}' = {trust.LABEL[trust.UNKNOWN]}")
    return 0


def _parse_range(s: str, n: int):
    if s in ("*", ""):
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
    """
    'R,C=V', 'R,C+=N', 'R,C-=N' (для 1D и осей -- 'I=V').
    R, C, I -- число, диапазон 3-5 или '*'. Возвращает {индекс: значение}.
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
    xs, ys = m.x.read(data), (m.y.read(data) if m.y else None)
    w = max(6, max(len(str(v)) for v in vals + xs + (ys or [])) + 1)
    cols = m.cols
    if m.kind == "2D":
        print(f"строки -- ось X 0x{m.x.addr:05X} [{m.x.unit or '?'}], "
              f"столбцы -- ось Y 0x{m.y.addr:05X} [{m.y.unit or '?'}]")
        print(" " * (w + 3) + "".join(f"{v:>{w}}" for v in ys))
        print(" " * (w + 3) + "-" * (w * cols))
        for r in range(m.shape[0]):
            row = vals[r * cols:(r + 1) * cols]
            mark = ["*" if cur[r * cols + c] != m.stock[r * cols + c] else " "
                    for c in range(cols)]
            print(f"{xs[r]:>{w}} |" + " " + "".join(
                f"{v:>{w - 1}}{k}" for v, k in zip(row, mark)))
    else:
        print(f"ось 0x{m.x.addr:05X} [{m.x.unit or '?'}]")
        print("  X : " + "".join(f"{v:>{w}}" for v in xs))
        print("  Z : " + "".join(
            f"{v:>{w - 1}}{'*' if a != b else ' '}" for v, a, b in zip(vals, cur, m.stock)))
    for ax in (m.x, m.y):
        if ax and ax.read(data) != ax.stock:
            print(f"ось {ax.name.upper()} отличается от стока: {ax.stock}")


def cmd_map(args) -> int:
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
    print(f"данные 0x{m.data:05X}, дескриптор 0x{m.desc:05X}, интерполятор {m.interp}, "
          f"читается из {', '.join(m.callers)}")
    print(f"структура: {trust.describe(m.trust)}")
    print(f"назначение: {trust.describe(m.purpose_trust)}")
    for ax in (m.x, m.y):
        if ax and m.shared[ax.name]:
            print(f"ось {ax.name.upper()} общая ещё с {len(m.shared[ax.name])} картами: "
                  + ", ".join(o.id for o in m.shared[ax.name]))
    bad = fw.map_problems(m)
    for b in bad:
        print(f"ЗАКРЫТА: {b}")
    print()

    edits = {"data": args.set, "x": args.set_x, "y": args.set_y}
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
        changes += fw.set_map(m, plan)
    except ValueError as e:
        print(e)
        return 1

    if not [c for c in changes if not c.startswith("ВНИМАНИЕ")]:
        print("значения уже такие, менять нечего")
        return 0
    for c in changes:
        print(c)
    if args.dry_run:
        print("\n--dry-run: файл не записан")
        return 0
    out = args.output or _default_out(args.file, f"map{m.data:05X}")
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
    print()
    rows = [(k, v) for k, v in db.items() if not k.startswith("_")]
    if args.type:
        rows = [(k, v) for k, v in rows if args.type.lower() in (v.get("type") or "").lower()]
    for k, v in sorted(rows):
        if v.get("unsupported"):
            print(f" ✗ {k:<12} {v.get('type') or '?':<6} НЕ ПОДДЕРЖАНО: {v['unsupported']}")
            continue
        mark = "+" if v.get("trust", {}).get("checked") else " "
        funcs = ",".join(v.get("functions", {}).keys())
        print(f" {mark} {k:<12} {v.get('type') or '?':<6} {funcs}")
    print()
    print(" '+' = разметка сверена с заводским образом, '✗' = семейство не поддержано")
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

    p = sub.add_parser("check", help="проверить контрольную сумму")
    p.add_argument("file")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("fix", help="пересчитать контрольную сумму")
    p.add_argument("file")
    p.add_argument("-o", "--output")
    p.set_defaults(func=cmd_fix)

    p = sub.add_parser("disable", help="отключить функцию по разметке")
    p.add_argument("file")
    p.add_argument("function", help="dk1 | dk2 | misfire | adsorber")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true", help="только проверить, не записывать")
    p.add_argument("--force", action="store_true", help="применить непроверенную разметку")
    p.set_defaults(func=cmd_disable)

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

    p = sub.add_parser("raw", help="группы адресов с неустановленным назначением")
    p.add_argument("file")
    p.add_argument("addr", nargs="?", help="адрес (0x89502) для чтения или записи")
    p.add_argument("value", nargs="?", help="новое значение байта")
    p.add_argument("-o", "--output")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_raw)

    p = sub.add_parser("maps", help="каталог калибровочных карт")
    p.add_argument("file")
    p.add_argument("--kind", choices=["1d", "2d", "1D", "2D"], help="только 1D или 2D")
    p.add_argument("--changed", action="store_true", help="только отличающиеся от стока")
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
    except core.ApplyError as e:
        print(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
