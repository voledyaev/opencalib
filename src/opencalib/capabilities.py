"""Capabilities of a file snapshot with the current edit protection settings."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from . import checksum, markup, trust


@dataclass(frozen=True)
class Capabilities:
    can_save: bool
    can_edit: bool
    map_count: int
    checksum_ok: bool | None
    checksum_text: str
    view: str
    edit: str
    save: str

    @property
    def lines(self):
        return ("Просмотр — " + self.view, "Изменение — " + self.edit, "Сохранение — " + self.save)


def inspect(fw, *, protected=True) -> Capabilities:
    data = bytes(fw.data)
    can_save = False
    ok = None
    profile = None
    try:
        profile = fw._csum_params()
        ok = checksum.verify(data, profile)
    except checksum.UnsupportedECU as error:
        checksum_text = f"Контрольная сумма: {error}"
        refusal = "профиль контрольной суммы не подтверждён"
    else:
        label = getattr(profile, "label", "Контрольная сумма")
        checksum_text = (profile.summary(data) if isinstance(profile, checksum.PrototypeParams)
                         else label + (" совпадает" if ok else " НЕ СОВПАДАЕТ"))
        refusal = "профиль КС допускает только проверку" if getattr(profile, "read_only", False) else ""
        if not refusal:
            try:
                fw.prepare_save()
            except (checksum.UnsupportedECU, ValueError) as error:
                refusal = str(error)
        can_save = not refusal

    cat = fw.map_catalog()
    table_problem = next((issue for m in cat.maps for issue in m.read_problems(data)), "") if cat else ""
    count = len(cat.maps) if cat and not table_problem else 0
    view = ["сравнение файлов"]
    if count:
        view.append(f"карты: {count}")
    elif table_problem:
        view.append(f"карты закрыты ({table_problem})")
    else:
        view.append(fw.map_notice())

    def allowed(level):
        return not protected or not trust.needs_confirm(level or trust.UNVERIFIED)

    edit = []
    limits = []
    readable = []
    try:
        parameters = fw.params()
    except ValueError as error:
        parameters = []
        limits.append(f"параметры: {error}")
    for p in parameters:
        try:
            p.read(data)
        except ValueError as error:
            limits.append(f"{p.title}: {error}")
        else:
            readable.append(p)
    if readable:
        view.append(f"параметры: {len(readable)}")
        n = sum(allowed(p.trust) for p in readable)
        if n:
            edit.append(f"параметры: {n}")
        if n < len(readable):
            limits.append("часть параметров закрыта защитой доверия")
    elif fw.m74_thresholds() or isinstance(profile, checksum.PrototypeParams):
        view.append("обороты и охлаждение")
        limits.append("параметры оборотов и охлаждения только для просмотра")

    if count:
        editable = [m for m in cat.maps if not cat.meta.get("read_only") and not m.read_only
                    and not m.problems(data, cat.dpp)]
        n = sum(allowed(m.purpose_trust) for m in editable)
        if n:
            edit.append(f"карты: {n}")
        elif editable:
            limits.append("правки карт закрыты защитой доверия к назначению")
        else:
            limits.append("карты только для просмотра")

    if can_save:
        for key, entry in markup.functions(fw.sw_id or "").items():
            if allowed(entry.get("trust")):
                try:
                    plan = fw.plan(key)
                    matches = plan and not fw.check(plan)
                except (KeyError, ValueError):
                    continue
                if matches:
                    edit.append("сверенные наборы")
                    break
        try:
            layout, monitors = fw.monitors()
        except ValueError:
            layout, monitors = None, []
        if layout and allowed(layout.trust):
            occurrences = Counter(code for mon in monitors for code in set(mon.codes))
            if any(occurrences[mon.codes[0]] == 1 for mon in monitors):
                edit.append("мониторы")
        if not protected and any(g["values"] for g in fw.raw_groups().values()):
            edit.append("размеченные адреса")

    if not can_save:
        edit_text = f"недоступно: {refusal}."
        save_text = f"недоступно: {refusal}."
    else:
        edit_text = ", ".join(edit) or "доступных правок при текущей защите нет"
        if limits:
            edit_text += ". " + ". ".join(reason[0].upper() + reason[1:] for reason in limits)
        edit_text += "."
        save_text = ("можно сохранить копию с пересчётом КС." if ok else
                     "можно сохранить копию. КС расходится и изменится даже без правок.")
        if not ok and count and cat.meta.get("factory_only"):
            save_text += " После пересчёта каталог точного заводского файла будет недоступен."
    return Capabilities(can_save, bool(can_save and edit), count, ok, checksum_text,
                        " · ".join(view) + ".", edit_text, save_text)
