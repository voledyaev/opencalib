"""Build a partial, unnamed 1D catalogue from known ST10 helper call patterns.

uv run python tools/build_st10_maps.py
Only exact inspected helper prefixes and argument-preserving input loads are
accepted. Additional factory-only 2D views require native checks at each callsite,
including all nodes, edge clamps and nine interior points. A conservative read-only ROM
fingerprint binds the descriptors, callsites and helpers; editable ranges must
remain outside it. Physical meaning remains unknown.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

from audit_st10_sets import CALL, tables, vector
from opencalib import checksum, markup
from opencalib.maps import factory_st10_curve_dtype

ROOT = Path(__file__).resolve().parents[1]
CODE_END = 0x60000
SOFTWARE = ("I428RF09", "I429RF02") + tuple(
    p + "303" + s for p in "IA" for s in ("CD04", "CE05", "CF06"))
# These instructions load only the interpolation input r14; r12/r13 keep the
# descriptor offset/page loaded immediately before them. Other gaps are omitted.
INPUT = re.compile(rb"(?:\xd7\x40[\x3c\x3d]\x00[\xf2\xc2]\xfe..|\xf0[\xe0-\xef]|\xc0[\x0e\x1e\x2e\x3e\x4e\x5e\x6e\x7e\x8e\x9e\xae\xbe\xce\xde\xee\xfe])?", re.S)


def code_guard(data):
    if len(data) < CODE_END:
        raise ValueError("image does not contain the protected ST10 ROM window")
    return {"addr": 0, "size": CODE_END,
            "sha256": hashlib.sha256(data[:CODE_END]).hexdigest()}


def check_binding_window(table, site):
    # A descriptor can remain intact while its caller starts passing a different
    # r12/r13 pointer. Protect the complete ROM window, not just helper prefixes.
    descriptor_size = 10 if "axis" in table else 16
    if not (0 <= table["helper"] < CODE_END
            and 0 <= site.start() < site.end() <= CODE_END
            and 0 <= table["descriptor"] < table["descriptor"] + descriptor_size <= CODE_END):
        raise ValueError("ST10 caller/helper/descriptor lies outside protected ROM")


def check_editable_ranges(entry, image_size):
    ranges = [(entry["data"], len(entry["stock"]), entry["dtype"])]
    ranges += [(entry[name]["addr"], entry[name]["n"], entry[name]["dtype"])
               for name in ("x", "y") if name in entry]
    for address, count, dtype in ranges:
        width = int(dtype[1:]) // 8
        if not (CODE_END <= address < address + count * width <= image_size):
            raise ValueError("editable ST10 calibration overlaps protected ROM or image boundary")


def factory_sites(data, candidates, calls, native):
    # A data address is the public map key. Multiple callsites can share it
    # only with identical descriptor bytes. An additional helper at such an
    # address needs its own native execution for the same axes and data.
    bindings = {}
    primary = {tab["values"] for tab in candidates
               if "shape" in tab and tab["helper"] == native["map_helper"]}
    for tab in candidates:
        desc = tab["descriptor"]
        size = 10 if "axis" in tab else 16
        bindings.setdefault(tab["values"], set()).add(data[desc:desc + size])
    out = []
    for tab in candidates:
        if ("shape" not in tab or tab["values"] not in primary
                or tab["callsite"] == native["map_callsite"]
                or len(bindings[tab["values"]]) != 1):
            continue
        site = calls[tab["callsite"]]
        # MOV r14,r8 or EXTP/MOV r14,mem; then EXTP/MOV r15,mem.
        if not re.fullmatch(rb"(?:\xf0\xe8|\xd7\x40\x3d\x00\xf2\xfe..)\xd7\x40\x3d\x00\xf2\xff..", site[3], re.S):
            continue
        check_binding_window(tab, site)
        axes = [vector(data, tab[key], n, 2) for key, n in zip(("x", "y"), tab["shape"])]
        if all(all(a < b for a, b in zip(axis, axis[1:])) for axis in axes):
            out.append(tab)
    return out


def native_row(tab, data):
    nx, ny = tab["shape"]
    clamps = 0
    for axis, n in ((tab["x"], nx), (tab["y"], ny)):
        points = vector(data, axis, n, 2)
        clamps += (points[0] > 0) + (points[-1] < 65535)
    return [tab[k] for k in ("callsite", "descriptor", "helper", "values")] + [
        nx, ny, nx * ny + 11 + clamps]


def curve_row(tab, data):
    width = tab["axis_width"]
    limit = 65535 if width == 2 else 255
    last = min(limit, tab["axis_values"][-1] + 1) if width == 2 else limit
    signed = factory_st10_curve_dtype(data, tab["helper"], width) == "s8"
    cases = 2 * (last + 1 + (last < limit))
    return [tab[key] for key in ("callsite", "descriptor", "helper", "axis", "values")] + [
        width, tab["count"], int(signed), cases]


def curve_types(sw, digest, candidates):
    report = json.loads((ROOT / "data/re/st10_curve_types" / (sw + ".json")).read_text())
    if report["software"] != sw or report["sha256"] != digest or report["move_psw_controls"] != 42:
        raise ValueError("curve cell-type evidence belongs to a different image")
    layouts = {(t["helper"], t["descriptor"], t["axis_width"], t["value_width"], t["count"])
               for t in candidates if "axis" in t}
    types = {}
    for probe in report["probes"]:
        fields = ("helper", "descriptor", "axis_width", "value_width", "points")
        helper, desc, aw, vw, n = (probe[k] for k in fields)
        if (helper, desc, aw, vw, n) not in layouts or helper in types:
            raise ValueError("unexpected curve helper or descriptor in type evidence")
        signed = probe["signed_values"]
        half = 1 << (vw * 8 - 1)
        mid = 0 if signed else half
        witness = probe["witnesses"]
        if (type(signed) is not bool or probe["signed_axis"] is not False
                or witness["forward"] != [half - 4, mid, half + 4]
                or witness["reverse"] != [half + 4, mid, half - 4]
                or witness["high_axis_clamps"] != [11, 10 + n]):
            raise ValueError("curve cell/axis type lacks its native controls")
        types[helper] = (aw, vw, ("s" if signed else "u") + str(vw * 8))
    if any(h not in types or types[h][:2] != (aw, vw) for h, desc, aw, vw, n in layouts):
        raise ValueError("incomplete curve type evidence")
    return types


def build(sw, data):
    if sw not in markup.identify(data):
        raise ValueError("software identity does not match requested catalogue")
    params = checksum.find_params(data)
    if checksum.expected(data, params) != checksum.stored(data, params):
        raise ValueError("stock checksum mismatch")
    proof = json.loads((ROOT / "data/re/st10_aux_sets" / (sw + ".json")).read_text())
    if proof["software"] != sw or proof["sha256"] != hashlib.sha256(data).hexdigest():
        raise ValueError("native auxiliary-map proof belongs to a different image")
    calls = {m.start(): m for m in CALL.finditer(data[:0x68000])}
    maps = {}
    factory_maps = {}
    native = proof["addresses"]
    candidates = tables(data)
    types = curve_types(sw, proof["sha256"], candidates)
    extra = factory_sites(data, candidates, calls, native)
    evidence = json.loads((ROOT / "data/re/st10_factory_maps" / (sw + ".json")).read_text())
    if (evidence["software"] != sw or evidence["sha256"] != proof["sha256"]
            or evidence["move_psw_controls"] != 42
            or evidence["tables"] != [native_row(tab, data) for tab in extra]):
        raise ValueError("factory-map proof does not match the candidate callsites")
    verified_sites = {tab["callsite"] for tab in extra}
    curves = [tab for tab in candidates if "axis" in tab and not INPUT.fullmatch(calls[tab["callsite"]][3])]
    curve_proof = json.loads((ROOT / "data/re/st10_factory_curves" / (sw + ".json")).read_text())
    if (curve_proof["software"] != sw or curve_proof["sha256"] != proof["sha256"]
            or curve_proof["move_psw_controls"] != 42
            or curve_proof["curves"] != [curve_row(tab, data) for tab in curves]):
        raise ValueError("factory-curve proof does not match the candidate callsites")
    curve_sites = {tab["callsite"] for tab in curves}
    binding_guard = code_guard(data)

    for table in candidates:
        if "axis" not in table:
            site = calls[table["callsite"]]
            native_map = table["callsite"] == native["map_callsite"]
            if not native_map and table["callsite"] not in verified_sites:
                continue
            nx, ny = table["shape"]
            check_binding_window(table, site)
            entry = {
                "kind": "2D", "descriptor_format": "st10_far_2d",
                "desc": table["descriptor"], "data": table["values"],
                "dtype": "u8", "shape": [nx, ny],
                "x": {"addr": table["x"], "n": nx, "dtype": "u16", "unit": "",
                      "stock": vector(data, table["x"], nx, 2)},
                "y": {"addr": table["y"], "n": ny, "dtype": "u16", "unit": "",
                      "stock": vector(data, table["y"], ny, 2)},
                "stock": vector(data, table["values"], nx * ny, 1),
                "interp": f"FUN_{table['helper']:06x}",
                "interp_note": "u16 axes, u8 values; x-major layout",
                "callers": [hex(table["callsite"])],
                "name": "Промежуточная цель из набора адсорбера" if native_map else None, "unit": "",
                "trust": "checked", "purpose_trust": "unknown",
                "code_guards": [binding_guard],
            }
            if native_map:
                if (table["descriptor"] != native["adsorber_descriptor"]
                        or table["helper"] != native["map_helper"] or table["shape"] != [8, 8]
                        or table["values"] != native["map_values"]
                        or site[3] != bytes.fromhex("d7403d00f2fe6800d7403d00f2ff6200")):
                    raise ValueError("native auxiliary descriptor/callsite mismatch")
                maps[(table["values"], "2D")] = entry
            elif entry["data"] in factory_maps:
                previous = factory_maps[entry["data"]]
                previous["callers"].extend(entry["callers"])
                previous["caller_descriptors"].append(entry["desc"])
                previous["caller_helpers"].append(table["helper"])
            else:
                entry.update(read_only=True, expected_image_sha256=proof["sha256"],
                             caller_descriptors=[entry["desc"]], caller_helpers=[table["helper"]])
                factory_maps[entry["data"]] = entry
            continue
        site = calls[table["callsite"]]
        factory_curve = table["callsite"] in curve_sites
        check_binding_window(table, site)
        dtype = types[table["helper"]][2]
        key = (table["values"], table["count"], table["axis"], table["axis_width"], dtype)
        if not factory_curve and key in maps:
            maps[key]["callers"].append(hex(table["callsite"]))
            continue
        n, aw, vw = table["count"], table["axis_width"], table["value_width"]
        values = vector(data, table["values"], n, vw)
        if dtype.startswith("s"):
            modulus = 1 << (8 * vw)
            values = [v if v < modulus // 2 else v - modulus for v in values]
        entry = {
            "kind": "1D", "descriptor_format": "st10_far_1d",
            "desc": table["descriptor"], "data": table["values"],
            "dtype": dtype, "shape": [n],
            "x": {"addr": table["axis"], "n": n, "dtype": f"u{aw * 8}",
                  "unit": "", "stock": vector(data, table["axis"], n, aw)},
            "stock": values,
            "interp": f"FUN_{table['helper']:06x}",
            "interp_note": f"u{8 * aw} axis, {dtype} values", "callers": [hex(table["callsite"])],
            "name": None, "unit": "", "trust": "checked", "purpose_trust": "unknown",
            "code_guards": [binding_guard],
        }
        if factory_curve:
            if table["values"] in factory_maps:
                raise ValueError("conflicting factory-curve data address")
            if factory_st10_curve_dtype(data, table["helper"], aw) != dtype:
                raise ValueError("factory-curve and helper type evidence disagree")
            entry.update(read_only=True, expected_image_sha256=proof["sha256"],
                         caller_descriptors=[entry["desc"]], caller_helpers=[table["helper"]])
            factory_maps[entry["data"]] = entry
        else:
            maps[key] = entry
    if (native["map_values"], "2D") not in maps:
        raise ValueError("missing native auxiliary map")
    entries = [*maps.values(), *factory_maps.values()]
    for entry in entries:
        check_editable_ranges(entry, len(data))
    # Address is the public map key; conflicting interpretations cannot share it.
    addresses = [m["data"] for m in entries]
    if len(addresses) != len(set(addresses)):
        raise ValueError("conflicting interpretations of a data address")
    return {"_meta": {
        "sw": sw, "image_sha256": hashlib.sha256(data).hexdigest(),
        "source": "exact ST10 helper prefixes and argument-preserving call patterns",
        "count_1d": sum(m["kind"] == "1D" for m in maps.values()),
        "count_2d": sum(m["kind"] == "2D" for m in maps.values()),
        "complete": False, "dpp": {},
        "factory_only_1d_calls": len(curves),
        "omitted_input_patterns": 0,
        "code_guard_scope": "read-only ROM [0, 0x60000); all published axes/data outside",
        "note": "descriptor bytes and ROM code binding checked; purpose and runtime reachability unestablished",
    }, "maps": sorted(maps.values(), key=lambda m: m["data"]),
        "factory_maps": sorted(factory_maps.values(), key=lambda m: m["data"])}


def main():
    for sw in SOFTWARE:
        data = (ROOT / "images/stock_public_c166" / (sw + ".bin")).read_bytes()
        catalogue = build(sw, data)
        path = ROOT / "data/maps" / (sw + ".json")
        path.write_text(json.dumps(catalogue, ensure_ascii=False, indent=1) + "\n")
        print(sw, catalogue["_meta"]["count_1d"], "1D +", catalogue["_meta"]["count_2d"], "2D;", len(catalogue["factory_maps"]), "additional factory-only tables")


if __name__ == "__main__":
    main()
