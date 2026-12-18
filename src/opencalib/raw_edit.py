"""Validate a single expert byte edit for preview and application."""
from dataclasses import dataclass

from . import checksum, m74, maps, markup, params, passport, trust


@dataclass(frozen=True)
class RawPlan:
    firmware: object
    sha256: str
    addr: int
    value: int
    expect: int
    current: int
    lines: tuple[str, ...]
    blockers: tuple[str, ...]

    def apply(self, fw):
        if fw is not self.firmware or fw.sha256() != self.sha256:
            raise ValueError("Образ изменился. Повторите предпросмотр адреса.")
        if self.blockers:
            raise ValueError("\n".join(self.blockers))
        if self.current != self.value:
            fw.data[self.addr] = self.value
            fw.log.append(f"0x{self.addr:05X}: {self.current:02X} -> {self.value:02X}")
        return self.current


def _bindings(fw, addr):
    binding = m74.inspection_profile(fw.data)
    editable = fw.params()
    # Thresholds remain readable even after edit eligibility is lost.
    fields_to_show = editable or (params.for_m74_layout(binding[1]) if binding else [])
    for param in fields_to_show:
        for slot in param.slots:
            if slot.addr <= addr < slot.addr + slot.width:
                status = trust.describe(param.trust) if editable else "по коду и первичному ID · только просмотр"
                yield f"Параметр {param.key} · {slot.label} · {status}"
        if any(g["addr"] <= addr < g["addr"] + g["size"] for g in param.code_guards):
            yield f"Код потребителя параметра {param.key} · {trust.describe(param.trust)}"
    for key, group in markup.functions(fw.sw_id or "").items():
        if any(e["addr"] == addr for e in group.get("edits", [])):
            yield f"Набор {key} · {group['title']} · {trust.describe(group.get('trust', trust.UNKNOWN))}"
    layout = fw.dtc_layout()
    if layout and (layout.mask <= addr < layout.mask + layout.count or
                   any(base <= addr < base + 2 * layout.count for base in layout.tables)):
        yield f"Таблица мониторов · {trust.describe(layout.trust)}"
    if fw.sw_id == "I444GI04" and passport.EEP_START <= addr < passport.EEP_END:
        yield "Область записей EEPROM · проверка через паспорт"
    if binding:
        _, fields = binding
        if (addr in (*fields["second"], fields["correction"], fields.get("rpm_gate")) or
                any(start <= addr < start + 2 for start in fields["rpm"][2:])):
            yield "Связанный порог или поправка М74 · подтверждено по коду"
    elif field := m74.prototype_field(fw.data, addr):
        yield f"{field} · I414DA01 по заводскому SHA-256 · только просмотр"
    catalog = fw.map_catalog()
    if catalog:
        positions = catalog.affected_fields([addr], fw.data)
        for table in catalog.structure_maps:
            if table.id in positions:
                location = maps.impact_lines({table.id: positions[table.id]})[0]
            elif (table.fields_at(addr) or any(a <= addr < b for a, b in table.structure_spans())):
                location = f"{table.id} · адрес в описании структуры карты"
            else:
                continue
            yield (f"Карта {location} · структура: {trust.describe(table.trust)} · "
                   f"назначение: {trust.describe(table.purpose_trust)}")


def _describe(fw, addr, original):
    if type(addr) is not int or not 0 <= addr < len(fw):
        raise ValueError("Смещение вне образа.")
    if original is not None and len(original) != len(fw):
        raise ValueError("Размер открытого файла отличается от текущего образа.")
    lines = []
    if original is not None:
        lines.append(f"В открытом файле: {original[addr]:02X}.")
    groups = fw.raw_groups()
    matches = [f"{key} · {g['title']} · {trust.describe(g['trust'])}" for key, g in groups.items()
               if any(address == addr for address, _ in g["values"])]
    lines.extend(matches or ["Адрес вне размеченных экспертных групп."])
    blockers = []
    if not any(g["values"] for g in groups.values()):
        blockers.append("Для этого профиля экспертная правка недоступна.")
    relations = []
    try:
        relations.extend(_bindings(fw, addr))
    except ValueError as error:
        blockers.append(f"Не удалось проверить привязки в разметке: {error}")
    lines.extend(relations)
    if relations:
        blockers.append("Адрес затрагивает структуру со штатной проверкой. Прямая правка закрыта.")
    profile = None
    try:
        profile = fw._csum_params()
        if addr in profile.pos:
            blockers.append("Адрес принадлежит полю КС. Его пересчитывает редактор.")
        if getattr(profile, "read_only", False):
            blockers.append("Профиль допускает только проверку КС.")
    except (ValueError, checksum.UnsupportedECU) as error:
        blockers.append(str(error))
    if not relations:
        lines.append("Другие привязки по текущей разметке не найдены.")
    return lines, blockers, profile


def inspect(fw, addr, original=None):
    lines, blockers, _ = _describe(fw, addr, original)
    return (f"0x{addr:05X} = {fw.data[addr]:02X}", *lines, *blockers)


def preview(fw, addr, value, expect, original=None):
    if any(type(v) is not int or not 0 <= v <= 255 for v in (expect, value)):
        raise ValueError("Ожидаемое значение и замена должны быть байтами 0…255.")
    lines, blockers, profile = _describe(fw, addr, original)
    current = fw.data[addr]
    lines.insert(0, f"0x{addr:05X} · сейчас {current:02X}, ожидается {expect:02X}, замена {value:02X}")
    if current != expect:
        blockers.append(f"Ожидаемый байт {expect:02X} отличается от текущего {current:02X}.")
    if not blockers:
        try:
            staged = fw.copy()
            staged.data[addr] = value
            staged.prepare_save()
            new_profile = staged._csum_params()
            if (fw.sw_id != staged.sw_id or type(profile) != type(new_profile)
                    or profile.pos != new_profile.pos
                    or getattr(profile, "routine", None) != getattr(new_profile, "routine", None)):
                blockers.append("Правка изменяет опознание ПО или профиль КС.")
        except (ValueError, checksum.UnsupportedECU) as error:
            blockers.append(str(error))
    lines.extend(blockers)
    return RawPlan(fw, fw.sha256(), addr, value, expect, current, tuple(lines), tuple(blockers))
