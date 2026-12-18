"""Reproduce the read-only M74 grid index without shipping ROM contents."""

import argparse
import csv
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

import audit_i414_axis_state
import audit_i414_factors
import audit_i414_fan
import audit_i414_four
import audit_i414_gains
import audit_i414_rows
import audit_i414_terms
import audit_i414_weights
import audit_m74_factor_selection as selection
import audit_m74_four_comparisons as four
import audit_m74_rpm_curves as reference
import audit_m74_threshold_terms as terms
from audit_m74_grid_roles import roles, shared_grids
from audit_m74_rpm_selection import selection as rpm_selection
from audit_m74_u8_grid_calls import positions
from derive_misfire_params import Img, derive_fuel_off, derive_misfire

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from opencalib import i444, m74, m74grids

OUTPUT = ROOT / "src/opencalib/data/m74_grids.json"


def detector(image, shared, rpm):
    data = image.d
    labels = roles(data, shared)
    labels.update(terms.roles(data, shared))
    labels.update(selection.roles(data, shared))
    labels.update(four.roles(data, shared))
    if len(shared) != 7 or set(labels.values()) != set(m74grids.ROLES):
        raise ValueError(f"consumer evidence missing: {image.path}")
    # A fixed 51 is only a property of this inventory. Revalidate it, the
    # alternative ROM value and the mode-dependent factors used in the UI.
    first, factor = shared[0]
    if data[first:first+256] != bytes([51])*256 or data[image.cal(reference.word(data, factor-50))] != 230:
        raise ValueError("factory factor or fallback changed")
    gains = {}
    if factor - shared[1][1] == 212:
        for name, i in (("selection", 1), ("addition", 5)):
            address = image.cal(reference.word(data, shared[i][1]-24))
            gains[name] = data[address]
    # Shared axes alone do not show how this result is used. Identify the
    # actual RPM window of the detector and the following store of RL4.
    cells, pc = shared[4]
    window = {a - 0xc00000 for a, _ in derive_misfire(image)["a"]}
    if (pc-54 not in window or data[pc-24:pc-20] != bytes.fromhex("4a88f86d")
            or reference.word(data, pc-2) != rpm
            or data[pc+4:pc+10] != bytes.fromhex("d7408003 f7f8")):
        raise ValueError("unconfirmed detector output")
    dest = reference.word(data, pc+10)
    if not 0 < dest < 0x4000:
        raise ValueError("unexpected RAM destination")
    return {"roles": {str(addr): name for addr, name in labels.items()},
            "gains": gains, "unresolved": [cells, dest]}


def build(folder):
    with (folder / "inventory.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 120 or len({r["sha256"] for r in rows}) != 120:
        raise ValueError("requires the complete M74 inventory")
    body = (folder / "I444GI04.bin").read_bytes()[0x1642c:0x16552]
    if hashlib.sha256(body).hexdigest() != m74grids.HELPER:
        raise ValueError("unexpected interpolation helper")
    profiles = {}
    sizes = Counter()
    clips = hashlib.sha256()
    for r in sorted(rows, key=lambda row: row["file"]):
        path = folder / r["file"]
        image = Img(str(path))
        data = image.d
        digest = hashlib.sha256(data).hexdigest()
        if digest != r["sha256"]:
            raise ValueError(f"inventory mismatch: {path.name}")
        if path.stem == "I414DA01":
            audit_i414_fan.check(data, (folder / "I444GI04.bin").read_bytes())
            audit_i414_rows.check(data)
            audit_i414_weights.check(data)
            audit_i414_four.check(data)
            audit_i414_gains.check(data)
            audit_i414_axis_state.check(data)
            terms_found = audit_i414_terms.roles(data)
            factors = audit_i414_factors.roles(data)
            tables = m74grids.prototype_tables(data)
            expected = {*factors, *terms_found, 0x84C4C, 0x88BA2, 0x84E4C, 0x85A4C, 0x86D44, 0x864A5,
                        0x89D70, 0x89DF0, 0x8534C, 0x88F42, 0x86F48, 0x86F6C,
                        0x869B8, 0x86972, 0x86E38, 0x890CA, 0x89372, 0x89272, 0x893F2,
                        0x88002, 0x8900A, 0x892F2}
            named = {m["data"] for m in tables if m["name"]}
            unnamed = {m["data"] for m in tables if not m["name"]}
            if len(tables) != 72 or len(named) != 71 or unnamed != {0x85D4C} or not expected <= named:
                raise ValueError("prototype grid roles differ")
            continue
        software, _ = m74.inspection_profile(data)
        if software != r["sw_id_img"]:
            raise ValueError(f"unexpected primary ID: {path.name}")
        fuel, = derive_fuel_off(image)
        if not fuel["pi"] or not fuel["rpm"]:
            raise ValueError(f"no RPM reference: {path.name}")
        helpers = list(positions(data, body))
        cells = set()
        calls = 0
        for helper in helpers:
            call = bytes((0xda, 0xc0 + (helper >> 16))) + struct.pack("<H", helper & 65535)
            for pc in positions(data, call):
                calls += 1
                cells.add(m74grids.binding(data, pc).cells)
        shared = shared_grids(image, body)
        if len(shared) != 7 or any(addr not in cells for addr, _ in shared):
            raise ValueError(f"detector grids missing: {path.name}")
        curves, clip = reference.check(image, fuel["rpm"])
        selector = rpm_selection(data, curves)
        clips.update(clip)
        profile = {"sw": software, "helpers": helpers, "rpm": fuel["rpm"], "count": len(cells),
                   "calls": calls, "reference": curves, **detector(image, shared, fuel["rpm"])}
        if selector:
            profile["selector"] = selector
        tables = m74grids.tables(data, profile, digest)
        sizes.update([len(tables)])
        if software == "I444GI04":
            if selector != i444.RPM_SELECTOR:
                raise ValueError("I444GI04 selection differs")
            # The full editor catalogue has its own permissions and signatures.
            known = json.loads((ROOT / "data/maps/I444GI04.json").read_text(encoding="utf-8"))
            expected = {m["data"]: m for m in known["maps"] if m["kind"] == "2D"}
            if cells != expected.keys():
                raise ValueError("I444GI04 grid inventory differs")
            for table in tables:
                old = expected[table["data"]]
                for key in ("stock", "shape", "callers", "caller_descriptors"):
                    if table[key] != old[key]:
                        raise ValueError(f"I444GI04 {key} differs")
            continue
        profiles[digest] = profile
    if clips.hexdigest() != reference.FIXTURE_SHA:
        raise ValueError("reference transfer paths differ from the Ghidra check")
    if len(profiles) != 118 or sizes != {25: 38, 26: 80, 27: 1}:
        raise ValueError(f"unexpected grid coverage: {sizes}")
    return profiles


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", nargs="?", type=Path, default=ROOT / "images/stock_public")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    profiles = build(args.folder)
    args.output.write_text(json.dumps(profiles, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(len(profiles), "images,", sum(p["count"] for p in profiles.values()), "factory grids,",
          sum(len(p["reference"])-1 for p in profiles.values()), "RPM curves")
