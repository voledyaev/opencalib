"""Build the M74 inspection index from the reviewed local image inventory."""

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

from audit_m74_fan_channels import derive_fan_channels
from audit_m74_rpm_selector import selector
from derive_misfire_params import Img, derive_fan, derive_fuel_off, markup_for

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from opencalib import checksum, m74
from opencalib import markup as markup_db

OUTPUT = ROOT / "src/opencalib/data/m74_thresholds.json"


def layout(image):
    fuel, = derive_fuel_off(image)
    fan, = [row for row in derive_fan(image) if row["roles"] == "ok"]
    if not fuel["pi"] or len(fuel["soft"]) != 1 + len(fuel["hard_alt"]):
        raise ValueError(f"ambiguous RPM limits in {image.path}")
    rpm = [fuel["hard"], fuel["soft"][0]]
    if fuel["hard_alt"]:
        other, = fuel["hard_alt"]
        rpm.extend((other, fuel["soft"][1]))
    result = {"rpm": rpm, "fan": [fan["off"], fan["on"]]}
    if fuel["hard_alt"]:
        _, _, result["rpm_gate"] = selector(image, fuel)
    extra = derive_fan_channels(image)
    if not extra or [extra["first_off"], extra["first_on"]] != result["fan"]:
        raise ValueError(f"inconsistent fan thresholds in {image.path}")
    result["second"] = [extra["second_off"], extra["second_on"]]
    result["correction"] = extra["correction"]
    result["corrects_off"] = extra["corrects_off"]
    return result


def check_scalar_ranges(fields, check, id_offset):
    primary = set(fields["fan"])
    primary.update(a + byte for a in fields["rpm"][:2] for byte in (0, 1))
    reserved = set(check.pos) | set(range(id_offset, id_offset + 8))
    reserved.update(fields["second"])
    reserved.add(fields["correction"])
    if "rpm_gate" in fields:
        reserved.add(fields["rpm_gate"])
    reserved.update(a + byte for a in fields["rpm"][2:] for byte in (0, 1))
    ranges = [(page - check.page_base) * checksum.PAGE for page, _ in check.routine]
    if len(primary) != 6 or primary & reserved:
        raise ValueError("primary scalar fields overlap")
    for addr in primary:
        if sum(base <= addr <= base + limit
               for base, (_, limit) in zip(ranges, check.routine)) != 1:
            raise ValueError(f"scalar address {addr:#x} outside unique checksum coverage")


def build(folder):
    markup = json.loads((ROOT / "data/markup.json").read_text(encoding="utf-8"))
    layouts = []
    profiles = {}
    with (folder / "inventory.csv").open(encoding="utf-8") as source:
        rows = list(csv.DictReader(source))
    if len({row["file"] for row in rows}) != 120 or len(rows) != 120:
        raise ValueError("expected 120 distinct M74 images")
    occurrences = {}
    for row in sorted(rows, key=lambda item: item["file"]):
        path = folder / row["file"]
        image = Img(str(path))
        data = image.d
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError(f"inventory mismatch: {path.name}")
        if path.stem == "I414DA01":
            continue
        ident = row["sw_id_img"]
        start = int(row["id_off"], 0)
        # The inventory points to the ID block. The second software string
        # can refer to a different calibration and cannot select its markup.
        offset = data.index(ident.encode("ascii"), start, start + 100)
        if len(ident) != 8 or len(data) not in (0xC0000, 0xD0000):
            raise ValueError(f"unexpected M74 format: {path.name}")
        fields = layout(image)
        if fields not in layouts:
            layouts.append(fields)
        key = hashlib.sha256(data[:0x70000]).hexdigest()
        profile = profiles.setdefault(key, {"offset": offset, "layout": layouts.index(fields), "ids": {}})
        if offset != profile["offset"] or fields != layouts[profile["layout"]]:
            raise ValueError(f"conflicting layout for the same code: {path.name}")
        known = markup_for(ident, markup) if path.stem == ident else None
        if known and (known["fuel"] != fields["rpm"][:2] or known["vent"] != fields["fan"]):
            raise ValueError(f"disagreement with markup: {path.name}")
        # Two factory files share both code and ID. Do not use this index to
        # resolve an ambiguous editable profile.
        occurrences[key, ident] = occurrences.get((key, ident), 0) + 1
        ids = profile["ids"]
        ids[ident] = bool(known) and ids.get(ident, True)
        if not known and path.stem == ident == row["sw_id2_img"] and not markup_db.identify(data):
            check = checksum.find_params(data)
            if checksum.verify(data, check):
                check_scalar_ranges(fields, check, offset)
                profile.setdefault("scalar_profiles", {})[ident] = {
                    "check_field": check.field,
                    "signature": m74.scalar_signature(data, fields, check.field),
                }
    for (key, ident), count in occurrences.items():
        if count > 1:
            profiles[key].get("scalar_profiles", {}).pop(ident, None)
    return {"layouts": layouts, "profiles": profiles}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    index = build(args.images)
    text = json.dumps(index, indent=1, sort_keys=True) + "\n"
    if args.write:
        OUTPUT.write_text(text, encoding="utf-8")
    elif OUTPUT.read_text(encoding="utf-8") != text:
        raise SystemExit("M74 inspection index differs")
    print(f"{len(index['profiles'])} code fingerprints, {len(index['layouts'])} layouts")


if __name__ == "__main__":
    main()
