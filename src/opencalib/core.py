"""Firmware images, checked edits and checksum calculation.

Check each edit against its expected current value. A valid offset for a
different ECU may point into an unrelated map here, so apply a set atomically.

Recalculate the checksum on normal saves and reject verification-only profiles.
In one measured case, 22 modified bytes with the old checksum triggered P0601
after roughly three minutes of engine operation.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from typing import Iterable, List, Optional, Sequence, Union

from . import checksum, m74, markup


class Edit:
    """A single edit with an address, expected byte and replacement byte."""

    __slots__ = ("addr", "expect", "value", "note")

    def __init__(self, addr: int, expect: int, value: int, note: str = ""):
        self.addr = int(addr)
        self.expect = int(expect)
        self.value = int(value)
        self.note = note

    def __repr__(self) -> str:
        return f"Edit(0x{self.addr:05X}, {self.expect:02X}->{self.value:02X})"


class Mismatch:
    """An edit that failed its precondition."""

    __slots__ = ("edit", "actual")

    def __init__(self, edit: Edit, actual: int):
        self.edit = edit
        self.actual = actual

    def __str__(self) -> str:
        return (
            f"0x{self.edit.addr:05X}: в образе {self.actual:02X}, "
            f"разметка ожидает {self.edit.expect:02X}"
        )


class ApplyError(Exception):
    """A rejected edit set with the list of mismatches."""

    def __init__(self, mismatches: Sequence[Mismatch]):
        self.mismatches = list(mismatches)
        super().__init__(f"{len(self.mismatches)} правок не прошли проверку")


class Firmware:
    """A firmware image in memory."""

    def __init__(self, data: bytes, path: Optional[str] = None):
        self.data = bytearray(data)
        self.path = path
        self._sw_id: Optional[str] = None
        self._csum: Optional[Union[checksum.Params, checksum.BlockParams, checksum.ReadOnlyCRCParams, checksum.PrototypeParams]] = None
        self._scalar_signature = None
        self.log: List[str] = []

    # --- Loading and saving ---

    @classmethod
    def load(cls, path: str) -> "Firmware":
        with open(path, "rb") as f:
            return cls(f.read(), path)

    def copy(self) -> Firmware:
        """Make an independent snapshot with the same profile restrictions."""
        staged = Firmware(bytes(self.data), self.path)
        staged._csum = self._csum
        staged._scalar_signature = self._scalar_signature
        return staged

    def prepare_save(self, recalc: bool = True) -> tuple[Firmware, str | None]:
        """Prepare the same bytes for preview and atomic save."""
        if not recalc and (isinstance(self._csum, checksum.PrototypeParams) or checksum.is_prototype(self.data)):
            raise checksum.UnsupportedECU(checksum.PrototypeParams.refusal)
        summary = None
        if self._scalar_signature is not None:
            profile, reason = m74.check_scalar_profile(self.data)
            if not profile:
                raise ValueError(f"Образ изменился после проверки профиля параметров М74. {reason}")
            if profile[0] != self._scalar_signature:
                raise ValueError("Образ изменился после проверки профиля параметров М74")
        staged = self.copy()
        if recalc:
            repaired = staged.fix_checksum()
            if isinstance(repaired, checksum.BlockResult):
                summary = repaired.summary
            else:
                lo, hi = repaired
                summary = f"{lo:02X} {hi:02X}"
        return staged, summary

    def save(self, path: str, recalc: bool = True, *, expected: bytes | None = None) -> dict:
        """Write the image, recalculating the checksum by default.

        Only the Python API exposes recalc=False. Skipping recalculation triggered
        P0601 on the tested M74 build. Other families have no such hardware evidence.
        """
        staged, summary = self.prepare_save(recalc)
        if expected is not None and staged.data != expected:
            raise ValueError("Образ изменился после предпросмотра. Повторите проверку.")
        result = {"path": path, "checksum": summary}
        # A failed write must not truncate an existing firmware or publish a
        # checksum/log update for a file that was never saved. Keep the temp
        # beside the destination so replace stays on the same filesystem.
        target = os.path.realpath(os.fspath(path))
        try:
            mode = os.stat(target).st_mode
        except FileNotFoundError:
            mode = None
        if mode is not None:
            if not stat.S_ISREG(mode):
                raise OSError(f"для сохранения нужен обычный файл: {path}")
            if not os.access(target, os.W_OK):
                raise PermissionError(f"нет доступа к файлу для записи: {path}")
        fd, temporary = tempfile.mkstemp(prefix=".opencalib-", dir=os.path.dirname(target))
        try:
            with os.fdopen(fd, "wb") as f:
                if mode is not None:
                    os.chmod(temporary, stat.S_IMODE(mode))
                if f.write(staged.data) != len(staged.data):
                    raise OSError("неполная запись образа прошивки")
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        self.data[:] = staged.data
        self._csum = staged._csum
        self.log.extend(staged.log)
        result["sha256"] = self.sha256()
        return result

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def __len__(self) -> int:
        return len(self.data)

    # --- Identification ---

    @property
    def sw_id(self) -> Optional[str]:
        """Identified software ID. A checksum profile may lack editing definitions."""
        # An ID in an ignored/padding window cannot override the primary slot
        # whose code/table profile was actually validated.
        if len(self.data) in (0xD0000, 0x90000) and self.data[:2] == b"\xfa\x00":
            try:
                profile = self._csum_params()
            except checksum.UnsupportedECU:
                pass
            else:
                if isinstance(profile, (checksum.BlockParams, checksum.ReadOnlyCRCParams)):
                    return profile.software
        # data is public and mutable, so neither ID nor ambiguity can be cached.
        found = markup.identify(bytes(self.data))
        # Some M74 files contain the ID of a different calibration as a second
        # string. A code fingerprint can rule it out, never grant new edits.
        if len(found) == 1:
            profile = m74.profile(self.data)
            if profile and (m74.primary_id(self.data, profile) != found[0]
                            or not profile["ids"].get(found[0])):
                return None
        self._sw_id = found[0] if len(found) == 1 else ""
        return self._sw_id or None

    def candidates(self) -> List[str]:
        """List all candidate identifiers so callers can detect ambiguity."""
        return markup.identify(bytes(self.data))

    # --- Checksum ---

    def _csum_params(self) -> Union[checksum.Params, checksum.BlockParams, checksum.ReadOnlyCRCParams, checksum.PrototypeParams]:
        # Recover the algorithm, summation limits and field address from the
        # machine code of this image as described in docs/CHECKSUM.md.
        # A raw edit can change the native summation limits or field address.
        # Reusing Params would validate the old algorithm against itself.
        current = checksum.find_params(bytes(self.data))
        if isinstance(self._csum, (checksum.BlockParams, checksum.ReadOnlyCRCParams, checksum.PrototypeParams)):
            if type(current) is not type(self._csum) or current.software != self._csum.software:
                raise checksum.UnsupportedECU("профиль КС сменился после опознания образа")
        self._csum = current
        return self._csum

    def verify_checksum(self) -> bool:
        return checksum.verify(bytes(self.data), self._csum_params())

    def fix_checksum(self):
        repaired = checksum.fix(self.data, self._csum_params())
        if isinstance(repaired, checksum.BlockResult):
            self.log.append("КС: " + repaired.summary)
            return repaired
        lo, hi = repaired
        self.log.append(f"КС пересчитана: {lo:02X} {hi:02X}")
        return lo, hi

    # --- Edits ---

    def check(self, edits: Iterable[Edit]) -> List[Mismatch]:
        """Check an edit set without applying it. An empty list means it can proceed."""
        out = []
        targets = {}
        for e in edits:
            if not 0 <= e.addr < len(self.data):
                raise ValueError(f"адрес правки {e.addr} вне образа размером {len(self.data)}")
            if not (0 <= e.expect <= 0xFF and 0 <= e.value <= 0xFF):
                raise ValueError(f"правка 0x{e.addr:05X}: ожидаемое и новое значения должны быть байтами")
            actual = self.data[e.addr]
            if e.addr in targets and targets[e.addr] != e.value:
                raise ValueError(f"конфликт правок 0x{e.addr:X}: цели "
                                 f"0x{targets[e.addr]:02X} и 0x{e.value:02X}; "
                                 f"в образе 0x{actual:02X}")
            targets[e.addr] = e.value
            if actual != e.expect:
                out.append(Mismatch(e, actual))
        return out

    def apply(self, edits: Iterable[Edit]) -> int:
        """Apply the complete set or raise ApplyError on mismatched bytes.

        Return the number of bytes that actually changed. Edits whose old
        and new values are identical leave that count unchanged.
        """
        edits = list(edits)
        bad = self.check(edits)
        if bad:
            raise ApplyError(bad)
        changed = 0
        for e in edits:
            if self.data[e.addr] != e.value:
                self.data[e.addr] = e.value
                changed += 1
        self.log.append(f"применено правок: {len(edits)}, изменено байт: {changed}")
        return changed

    # --- Edit sets from definitions ---

    def plan(self, function: str) -> List[Edit]:
        """Prepare the edit set for a function ('dk2', 'dk1', 'misfire', 'adsorber')."""
        if not self.sw_id:
            raise KeyError("ЭБУ не опознан")
        funcs = markup.functions(self.sw_id)
        f = funcs.get(function)
        if not f:
            raise KeyError(f"для {self.sw_id} нет функции {function!r}")
        if "error" in f:
            raise KeyError(f"разметка {function!r} повреждена: {f['error']}")
        return [
            Edit(e["addr"], e["stock"], e["off"], f["title"])
            for e in f["edits"]
        ]

    # --- Scalar parameters ---

    def m74_thresholds(self):
        return m74.inspect(self.data)

    def params(self):
        """List editable parameters such as fuel cutoff and fan thresholds."""
        from . import params as _params

        sw_id = self.sw_id
        if sw_id:
            return _params.for_ecu(sw_id)
        profile = m74.scalar_profile(self.data)
        return _params.for_m74_layout(profile[1]) if profile else []

    def read_param(self, key: str):
        """Return (Param, current values) or raise KeyError."""
        from .params import resolve

        param = resolve(self.params(), key)
        if param is None:
            raise KeyError(f"нет доступного параметра {key!r}")
        return param, param.read(bytes(self.data))

    def set_param(self, key: str, values) -> List[str]:
        """Write one value per slot and return descriptions of the changes.

        None leaves a slot untouched. Each slot rejects values outside its
        storage range to prevent silent truncation.
        """
        p, before = self.read_param(key)
        values = list(values)
        if len(values) != len(p.slots):
            raise ValueError(
                f"{p.title}: ожидалось {len(p.slots)} значений, получено {len(values)}"
            )
        # A failure in a later slot must leave earlier slots untouched.
        pending = self.data.copy()
        changes = []
        for slot, old, new in zip(p.slots, before, values):
            if new is None or int(new) == old:
                continue
            slot.write(pending, int(new))
            changes.append(f"{p.title} / {slot.label}: {old} -> {int(new)} {p.unit}")
        p.validate(p.read(pending))
        if changes and not self.sw_id:
            profile, reason = m74.check_scalar_profile(self.data)
            if not profile:
                raise ValueError(f"Профиль параметров М74 изменился. {reason}")
            # Keep subsequent edits/reopen subject to the same live checksum test.
            checksum.fix(pending, profile[2])
            self._scalar_signature = profile[0]
        self.data[:] = pending
        self.log.extend(changes)
        return changes

    # --- Maps ---

    def map_catalog(self):
        """Return the catalog for this software version or None if unavailable."""
        from . import maps as _maps

        return _maps.load(self.sw_id, image_sha256=self.sha256(), data=self.data)

    def map_notice(self) -> str:
        """Explain why the image has no matching catalog."""
        from . import m74grids

        primary = m74.inspection_profile(self.data)
        if primary and any(p["sw"] == primary[0] for p in m74grids.index().values()):
            return (f"Карты {primary[0]} доступны только для просмотра в точном заводском файле. "
                    "Этот файл отличается от эталона. Откройте исходный файл, чтобы увидеть карты.")
        return f"Для {self.sw_id} каталога карт нет" if self.sw_id else "ЭБУ не опознан"

    def find_map(self, key: str):
        """Look up a map by data address or name, raising KeyError if absent."""
        cat = self.map_catalog()
        if not cat:
            raise KeyError(f"для {self.sw_id or 'неопознанного ЭБУ'} каталога карт нет")
        m = cat.find(key)
        if not m:
            raise KeyError(f"карты {key!r} в каталоге {cat.sw_id} нет")
        return m

    def map_problems(self, m) -> List[str]:
        """List reasons to block this map edit. An empty list permits editing."""
        catalog = self.map_catalog()
        if catalog is None:
            return ["каталог открытого образа не опознан; привязка карты недоступна"]
        if catalog.meta.get("read_only") and not m.read_only:
            return ["только просмотр: открытый каталог не допускает правок"]
        return m.problems(bytes(self.data), catalog.dpp)

    def set_map(self, m, changes: dict, expect: Optional[dict] = None) -> List[str]:
        """Commit map cells and axis nodes as one atomic edit set.

        The changes mapping holds index-to-value pairs for each of data, x
        and y. The optional expect mapping uses the same format for the
        values shown to the user. Plan all parts and apply them to a copy.
        A data array can double as another table's axis, so validate every
        affected structure before committing any bytes or log entries.

        Reject edits when the map fails to match its catalog definition.
        The meaning of the addresses is uncertain in that case. The checksum
        is recalculated by save().
        """
        staged, notes, _, _ = self._prepare_map(m, changes, expect)
        if staged is not None:
            self.data[:] = staged.data
            self.log.extend(staged.log)
            self.log.extend(notes)
        return notes

    def preview_map(self, m, changes: dict, expect: Optional[dict] = None):
        """Validate the same plan and return affected cells and axis nodes by map."""
        _, _, catalog, touched = self._prepare_map(m, changes, expect)
        return catalog.affected_fields(touched, self.data) if touched else {}

    def _prepare_map(self, m, changes, expect):
        from . import maps as _maps

        unknown = set(changes) - {"data", "x", "y"}
        if unknown:
            raise ValueError(f"неизвестные части карты: {', '.join(sorted(unknown))}")
        bad = self.map_problems(m)
        if bad:
            raise ValueError(f"{m.title}: правка закрыта -- " + "; ".join(bad))
        edits, notes = [], []
        data = bytes(self.data)
        for part, values in changes.items():
            if not values:
                continue
            e, n = _maps.plan(m, data, part, values, (expect or {}).get(part))
            edits += e
            notes += n
        if not edits:
            return None, [], None, set()
        staged = Firmware(data)
        staged.apply(edits)
        catalog = self.map_catalog()
        touched = {edit.addr for edit in edits if edit.expect != edit.value}
        # I303 data68FCC is axis68FCC of the inverse lookup68FF5 (and vice
        # versa). A valid value edit must not invalidate another live axis.
        for related in [m] + catalog.structure_maps:
            if related is not m and not any(start <= address < end
                    for start, end in related.structure_spans() for address in touched):
                continue
            problems = related.structure_problems(staged.data, catalog.dpp)
            if problems:
                raise ValueError(f"связанная карта {related.id} не проходит проверку: "
                                 + "; ".join(problems))
        return staged, notes, catalog, touched

    # --- Diagnostic monitors ---

    def dtc_layout(self):
        """Return the monitor layout or None if it cannot be derived."""
        from . import dtc as _dtc

        return _dtc.find_layout(bytes(self.data), self.sw_id)

    def monitors(self):
        """List monitors with their codes and current state."""
        from . import dtc as _dtc

        lay = self.dtc_layout()
        return (lay, _dtc.read(bytes(self.data), lay)) if lay else (None, [])

    def default_monitor_value(self) -> int:
        """Estimate the typical enabled monitor value in this image.

        Zeroing a slot loses its original processing class. Use the most
        frequent active class (3, 4 or 5) as a guess when re-enabling it.
        The command warns the user about this assumption.
        """
        _, mons = self.monitors()
        vals = [m.value for m in mons if m.value]
        if not vals:
            return 3
        return max(set(vals), key=vals.count)

    def set_monitor(self, code: str, enable: bool, value: Optional[int] = None):
        """Enable or disable the monitors associated with a diagnostic code.

        Return a list of (Monitor, old value, new value) tuples.
        The checksum is recalculated by save().
        """
        from . import dtc as _dtc

        lay = self.dtc_layout()
        if not lay:
            raise KeyError("раскладка мониторов не найдена")
        targets = _dtc.by_code(bytes(self.data), lay, code)
        if not targets:
            raise KeyError(f"монитора для {code} в этом образе нет")
        new = 0 if not enable else (value if value is not None
                                    else self.default_monitor_value())
        out = []
        for m in targets:
            old = self.data[m.addr]
            if old == new:
                continue
            self.data[m.addr] = new
            out.append((m, old, new))
            self.log.append(
                f"монитор {', '.join(m.names)} (idx {m.index}): {old} -> {new}"
            )
        return out

    # --- Raw address groups ---

    def raw_groups(self) -> dict:
        """Return address groups with unknown functions.

        Expose offsets and current bytes for manual inspection. These groups
        have neither conversion formulas nor verified stock-to-disabled pairs,
        so there is no basis for suggesting a replacement.
        """
        if not self.sw_id:
            return {}
        entry = markup.get(self.sw_id) or {}
        out = {}
        for key, g in (entry.get("raw") or {}).items():
            out[key] = {
                "title": g["title"],
                "trust": g.get("trust", "unknown"),
                "values": [(a, self.data[a]) for a in g["addr"] if 0 <= a < len(self.data)],
                "unavailable": [a for a in g["addr"] if not 0 <= a < len(self.data)],
            }
        return out

    def inspect_raw(self, addr: int, *, original=None):
        from . import raw_edit

        return raw_edit.inspect(self, addr, original)

    def preview_raw(self, addr: int, value: int, expect: int, *, original=None):
        from . import raw_edit

        return raw_edit.preview(self, addr, value, expect, original)

    def poke(self, addr: int, value: int, expect: Optional[int] = None) -> int:
        return self.preview_raw(addr, value, expect).apply(self)

    def available(self) -> dict:
        """List functions available for this ECU."""
        if not self.sw_id:
            return {}
        out = {}
        for key, f in markup.functions(self.sw_id).items():
            out[key] = {
                "title": f["title"],
                "edits": len(f.get("edits", [])),
                "error": f.get("error"),
            }
        return out
