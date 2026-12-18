"""Partial compact-u8 catalogues using the native-tested B120EQ16 helper.

Only exact argument-preserving call patterns are accepted. This establishes
layout and byte contracts, not physical purpose or runtime reachability.
"""
import hashlib
import json
from pathlib import Path
import re

from audit_st10_sets import CALL, u16
from opencalib import checksum, checksum_b120, grid797

ROOT = Path(__file__).resolve().parents[1]
HELPERS = {'22YB072S': 140854,
 '22YC041S': 140850,
 'B101CR01': 140838,
 'B101CR02': 140838,
 'B102CR06': 140838,
 'B103CU03': 140838,
 'B103EQ12': 140688,
 'B103ER12': 140688,
 'B104CR01': 140838,
 'B104CR02': 140838,
 'B104DQ17': 140688,
 'B104DR17': 140688,
 'B105DQ09': 140688,
 'B105DR09': 140688,
 'B105DR10': 140838,
 'B108DQ09': 140688,
 'B108DR09': 140688,
 'B109DR02': 140838,
 'B114ER17': 140838,
 'B114ER18': 140838,
 'B119DQ01': 140838,
 'B119DR02': 140838,
 'B11KSS01': 140846,
 'B120EQ16': 140688,
 'B120ER16': 140688,
 'B120ER17': 140838,
 'B120ER19': 140838,
 'B121ER17': 140838,
 'B122HR01': 140838,
 'B122HR91': 140846,
 'B126ER02': 140884,
 'B126ES01': 140880,
 'B133ER17': 140838,
 'B13KSS02': 140846,
 'B173CR03': 140838,
 'B173DR01': 140838,
 'B174CR03': 140838,
 'B174CT04': 140834,
 'B174DR03': 140838,
 'B174DT05': 140834,
 'B174DT06': 140834,
 'B174DT07': 140834}
INPUT = re.compile(rb"(?:(?:\xd7\x40[\x3c\x3d]\x00)?\xc2\xfe..|\xc0\x8e|\xe0\x0e)", re.S)


def guard(data, address, size):
    return {"addr": address, "size": size,
            "sha256": hashlib.sha256(data[address:address + size]).hexdigest()}


def validate_helper(data, helper, body, digest):
    if not body or hashlib.sha256(body).hexdigest() != digest:
        raise ValueError("native helper body evidence differs")
    if data[helper:helper + len(body)] != body:
        raise ValueError("full compact helper body differs from native-tested B120EQ16")


def load_2d_layout(sw, data, checksum_proof):
    """Require per-image evidence; native transfer covers typed slices, not enclosing callers."""
    folder = ROOT / "data/re/797_maps_2d"
    manifest = json.loads((folder / "layout_manifest.json").read_text())
    profiles = {p["software"]: p for p in manifest["profiles"]}
    if set(profiles) != set(HELPERS) or manifest["native_representative_count"] != 10:
        raise ValueError("2D native profile scope differs")
    grid = profiles[sw]
    def require(condition, message):
        if not condition:
            raise ValueError("2D native proof: " + message)
    require(grid["source_sha256"] == checksum_proof["source_sha256"] == hashlib.sha256(data).hexdigest(), "factory image differs")
    require(grid["stock_checksum_status"] == checksum_proof["stock_checksum_status"]
            and grid["reference_checksum_matches"] == (checksum_proof["stock_checksum_status"] == "matches"), "reference checksum status differs")
    rep = profiles[grid["native_representative"]]
    require(grid["native_evidence"] == rep["software"] + "_native.json", "group evidence differs")
    evidence = json.loads((folder / grid["native_evidence"]).read_text())
    require(evidence["software"] == rep["software"] and evidence["source_sha256"] == rep["source_sha256"], "representative identity differs")
    require(evidence["group_key"] == rep["group_key"] == grid["group_key"], "native group parameters differ")
    require(evidence["axis_writer_cases"] == 256 and evidence["composition_cases"] == 410
            and not evidence["hardware_executed"] and not evidence["whole_caller_executed"], "native scope differs")
    keys = ("axis_helper", "lookup_helper", "axis_writer", "consumer", "row_count_address", "column_count_address", "values", "row_input", "column_input", "row_ram", "column_ram", "output_ram")
    require(evidence["invocation_parameters"] == {k: rep[k] for k in keys}, "native invocation operands differ")
    require(grid["group_key"] == [grid[k] for k in ("axis_helper", "lookup_helper", "column_input", "row_input", "column_ram", "row_ram", "output_ram")], "own RAM binding differs")
    require(grid["full_helper_bytes_equal_native_representative"] and grid["own_slices_typed_operands_validated"], "unproven transfer")
    for role, size in (("axis", 130), ("lookup", 116)):
        start, end = grid[role + "_helper"], grid[role + "_helper_end"]
        measured = evidence["functions"][role]
        require(end - start == size == measured["end_exclusive"] - measured["start"], "full helper boundaries differ")
        require(hashlib.sha256(data[start:end]).hexdigest() == grid[role + "_helper_sha256"] == measured["sha256"], "full helper bytes differ")
    for role, size in (("axis_writer", 64), ("consumer", 54)):
        start, end = grid[role], grid[role + "_end"]
        require(end - start == size and end <= 0xB0000, "own slice boundaries differ")
        require(hashlib.sha256(data[start:end]).hexdigest() == grid[role + "_sha256"], "own preserving slice differs")
    w, c = data[grid["axis_writer"]:grid["axis_writer_end"]], data[grid["consumer"]:grid["consumer_end"]]
    # Validate decoded pointer/page operands as well as hashes: a proof row must
    # describe its own complete argument-producing slices, not another image's.
    get = lambda b, at: int.from_bytes(b[at:at + 2], "little")
    require((get(w, 6) << 14) + get(w, 2) == grid["column_count_address"]
            and (get(w, 38) << 14) + get(w, 34) == grid["row_count_address"], "own axis pointer differs")
    require((get(c, 26) << 14) + get(c, 22) == grid["values"]
            and (get(c, 34) << 14) + get(c, 30) == grid["column_count_address"], "own data/stride pointer differs")
    require(get(w, 10) == grid["column_input"] and get(w, 42) == grid["row_input"], "own input differs")
    require(0xF4000 + get(w, 18) == 0xF4000 + get(w, 30) == 0xF4000 + get(c, 6) == grid["column_ram"]
            and 0xF4000 + get(w, 50) == 0xF4000 + get(w, 62) == 0xF4000 + get(c, 16) == grid["row_ram"]
            and 0xF4000 + get(c, 52) == grid["output_ram"], "own result operands differ")
    require((w[21] << 16 | get(w, 22)) == (w[53] << 16 | get(w, 54)) == grid["axis_helper"]
            and (c[37] << 16 | get(c, 38)) == grid["lookup_helper"], "own call target differs")
    require((grid["rows"], grid["columns"], grid["row_stride"]) == (12, 16, 16), "shape/stride differs")
    for role, n in (("row", 12), ("column", 16)):
        count, axis = grid[role + "_count_address"], grid[role + "_axis"]
        require(axis == count + 1 and data[count] == n, "axis count differs")
        raw = data[axis:axis + n]
        require(list(raw) == grid[role + "_axis_values"] and hashlib.sha256(raw).hexdigest() == grid[role + "_axis_sha256"], "own axis bytes differ")
        require(all(a < b for a, b in zip(raw, raw[1:])), "axis is not increasing")
    require(hashlib.sha256(data[grid["values"]:grid["values"] + 192]).hexdigest() == grid["values_sha256"], "own stock matrix differs")
    for start, size in ((grid["values"], 192), (grid["row_count_address"], 13), (grid["column_count_address"], 17)):
        require(0xB0000 <= start and start + size <= 0xB7800 and (start & 0x3FFF) + size <= 0x4000, "calibration bounds differ")
    require(grid["code_guard"] == {"start": 0, "end_exclusive": 0xB0000, "sha256": hashlib.sha256(data[:0xB0000]).hexdigest()}, "full ROM binding differs")
    return grid


def build_catalogue(sw, data):
    if sw not in HELPERS:
        raise ValueError("no audited compact helper for this software")
    reference = json.loads((ROOT / "data/re/b120_aux_sets/B120EQ16.json").read_text())
    manifest = json.loads((ROOT / "data/re/797_groups/guardmanifest_all.json").read_text())
    proof = next((p for p in manifest["profiles"] if p["software"] == sw), None)
    if proof is None or not proof["algorithm_native_verified"] or not proof["full_function_bytes_equal_native_reference"]:
        raise ValueError("no measured canonical factory profile for catalogue")
    params = checksum.find_params(data)
    if not isinstance(params, checksum.BlockParams) or params.software != sw:
        raise ValueError("canonical checksum profile does not match catalogue name")
    if hashlib.sha256(data).hexdigest() != proof["source_sha256"]:
        raise ValueError("native factory proof belongs to a different image")
    reference_checksum_matches = checksum.verify(data, params)
    if reference_checksum_matches != (proof["stock_checksum_status"] == "matches"):
        raise ValueError("factory checksum status differs from measured reference")
    mismatches = checksum_b120.verify(data)
    if [m.index for m in mismatches] != proof["stock_mismatch_indices"]:
        raise ValueError("factory checksum mismatch indices differ from measured reference")
    for actual, measured in zip(mismatches, proof["stock_checksum_differences"]):
        if (actual.stored != int(measured["stored"], 16)
                or actual.calculated != int(measured["calculated"], 16)):
            raise ValueError("factory stored/calculated checksum differs from measured reference")
    curve = reference["misfire_curve"]
    helper = HELPERS[sw]
    body = bytes.fromhex(curve["helper_body_hex"])
    if len(body) != 116:
        raise ValueError("native compact helper evidence is not the measured full 116-byte body")
    occurrences = [m.start() for m in re.finditer(re.escape(body), data[:0xB0000])]
    if occurrences != [helper]:
        raise ValueError("full compact helper is not unique at its measured address")
    validate_helper(data, helper, body, curve["helper_body_sha256"])
    curves, omitted = {}, []
    for site in CALL.finditer(data[:0xB0000]):
        if site.start() % 2 or (site[4][0] << 16 | u16(site[5])) != helper:
            continue
        offset, page = u16(site[1]), u16(site[2])
        if offset >= 0x4000 or page not in (0x2C, 0x2D, 0x2E, 0x2F):
            omitted.append({"callsite": hex(site.start()), "reason": "unestablished pointer range"})
            continue
        if not INPUT.fullmatch(site[3]):
            omitted.append({"callsite": hex(site.start()), "reason": "unestablished argument preservation"})
            continue
        desc = page * 0x4000 + offset
        n = data[desc]
        if not 2 <= n <= 48 or desc + 1 + 2 * n > len(data):
            omitted.append({"callsite": hex(site.start()), "reason": "unestablished table dimensions"})
            continue
        if offset + 1 + 2 * n > 0x4000:
            omitted.append({"callsite": hex(site.start()), "reason": "table crosses supplied EXTP page"})
            continue
        if desc < 0xB7B00 and desc + 1 + 2 * n > 0xB7800:
            omitted.append({"callsite": hex(site.start()), "reason": "table overlaps checksum descriptors"})
            continue
        values = desc + 1 + n
        if values not in curves:
            curves[values] = {
                "kind": "1D", "descriptor_format": "compact_u8_1d",
                "desc": desc, "data": values, "dtype": "u8", "shape": [n],
                "x": {"addr": desc + 1, "n": n, "dtype": "u8", "unit": "",
                      "stock": list(data[desc + 1:values])},
                "stock": list(data[values:values + n]), "interp": f"FUN_{helper:06x}",
                "interp_note": "u8 count, inline u8 axis, inline u8 values; native-tested helper",
                "name": None, "unit": "", "trust": "checked", "purpose_trust": "unknown",
                "callers": [], "code_guards": [guard(data, helper, len(body))],
            }
        curves[values]["callers"].append(hex(site.start()))
        curves[values]["code_guards"].append(guard(data, site.start(), site.end() - site.start()))
    grid = load_2d_layout(sw, data, proof)
    if sw == "B120EQ16":
        # Preserve the original catalogue entry and independently check its old layout.
        layouts = json.loads((ROOT / "data/re/b120_dk1_effect/layouts.json").read_text())
        assert layouts["sha256"] == proof["source_sha256"]
        original_grid = next(m for m in layouts["structures"] if m["kind"] == "2D_u8_values_u8_axes")
        assert all(grid[k] == original_grid[k] for k in ("rows", "columns", "row_stride", "row_axis", "column_axis", "row_count_address", "column_count_address", "values", "lookup_helper", "axis_writer", "consumer"))
    if grid:
        nx, ny = grid["rows"], grid["columns"]
        assert grid["row_stride"] == ny and nx == 12 and ny == 16
        assert data[grid["row_count_address"]] == nx and data[grid["column_count_address"]] == ny
        assert list(data[grid["row_axis"]:grid["row_axis"] + nx]) == grid["row_axis_values"]
        assert list(data[grid["column_axis"]:grid["column_axis"] + ny]) == grid["column_axis_values"]
        curves[grid["values"]] = {
            "kind": "2D", "descriptor_format": "separate_u8_2d",
            "desc": grid["row_count_address"], "data": grid["values"], "dtype": "u8",
            "shape": [nx, ny],
            "x": {"addr": grid["row_axis"], "n": nx, "dtype": "u8", "unit": "", "stock": grid["row_axis_values"]},
            "y": {"addr": grid["column_axis"], "n": ny, "dtype": "u8", "unit": "", "stock": grid["column_axis_values"]},
            "stock": list(data[grid["values"]:grid["values"] + nx * ny]),
            "interp": f"FUN_{grid['lookup_helper']:06x}",
            "interp_note": "native-tested Q8 axis indices and u8 bilinear lookup; x-major layout",
            "name": None, "unit": "", "trust": "checked", "purpose_trust": "unknown",
            "callers": [hex(grid["axis_writer"]), hex(grid["consumer"])],
            # Protect the code deriving the two Q8 indices, fixed stride and data
            # pointer together. Calibration edits above B0000 remain possible.
            "code_guards": [guard(data, 0, 0xB0000)],
        }
    siblings = json.loads((ROOT / "data/re/797_maps_2d/shared_axes.json").read_text())
    sibling, = [entry for entry in siblings if entry["software"] == sw]
    consumer, values = sibling["consumer"], sibling["values"]
    if (sibling["image_sha256"] != proof["source_sha256"] or values in curves
            or values + nx * ny != grid["values"]
            or guard(data, consumer, 40)["sha256"] != sibling["consumer_sha256"]
            or guard(data, values, nx * ny)["sha256"] != sibling["values_sha256"]
            or grid797.binding(data, grid["axis_writer"], consumer) !=
               (grid["row_count_address"], grid["column_count_address"], values, grid["lookup_helper"])):
        raise ValueError("797 shared-axis matrix differs from factory evidence")
    factory_grid = {
        **curves[grid["values"]], "descriptor_format": grid797.FORMAT,
        "factory_only": True, "read_only": True, "expected_image_sha256": proof["source_sha256"],
        "data": values, "stock": list(data[values:values + nx * ny]),
        "callers": [hex(grid["axis_writer"]), hex(consumer)],
        "code_guards": [guard(data, grid["axis_writer"], 64), guard(data, consumer, 40)],
        "interp_note": "Shared Q8 axis writer, own lookup caller and u8 array; 12 rows, 16 bytes per row",
    }
    catalogue = {"_meta": {
        "sw": sw, "image_sha256": proof["source_sha256"], "dpp": {}, "complete": False,
        "count_1d": sum(m["kind"] == "1D" for m in curves.values()),
        "count_2d": sum(m["kind"] == "2D" for m in curves.values()),
        "count_factory_2d": 1,
        "source": "native-tested compact-u8 helper and argument-preserving call patterns",
        "note": "byte/structure checks only; physical purpose and runtime reachability unestablished",
        "omitted_candidates": omitted,
        "reference_checksum_matches": reference_checksum_matches,
        "reference_checksum_status": proof["stock_checksum_status"],
        "reference_checksum_differences": proof["stock_checksum_differences"],
        "reference_checksum_scope": "original factory input; no normalized image used as native stock proof",
    }, "maps": sorted(curves.values(), key=lambda m: m["data"]), "factory_maps": [factory_grid]}
    if sw != "B120EQ16":
        catalogue["_meta"]["source"] = "full helper body equals native-tested B120EQ16; own argument-preserving callers"
        catalogue["_meta"]["checksum_profile"] = params.software
        catalogue["_meta"]["helper_reference"] = {"software": "B120EQ16", "sha256": curve["helper_body_sha256"]}
        for m in catalogue["maps"]:
            if m["kind"] != "1D":
                continue
            m["interp_note"] = "u8 count/axis/values; full helper body equals native-tested B120EQ16"
    return catalogue


def main():
    for sw in HELPERS:
        data = (ROOT / "images/stock_public_797" / (sw + ".bin")).read_bytes()
        catalogue = build_catalogue(sw, data)
        target = ROOT / "data/maps" / (sw + ".json")
        target.write_text(json.dumps(catalogue, ensure_ascii=False, indent=1) + "\n")
        meta = catalogue["_meta"]
        print(f"{sw}: {meta['count_1d']} compact 1D, {meta['count_2d']} 2D; "
              f"{meta['count_factory_2d']} factory-only 2D; "
              f"{len(meta['omitted_candidates'])} compact candidates omitted with reasons")


if __name__ == "__main__":
    main()
