"""Compare the ROM ranges used by the four reviewed 797 lookup argument forms."""

import argparse
import hashlib
import json
from collections import Counter
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "data/re"


def profiles(path, key):
    evidence = json.loads((REPORTS / path).read_bytes())
    rows = evidence if isinstance(evidence, list) else evidence["profiles"]
    indexed = {row[key]: row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError(f"duplicate image in {path}")
    return indexed


def grid_ranges(published, sibling, literal, selected, wrappers):
    """Yield value and axis-point extents alongside size fields and alignment padding."""

    def ranges(values, rows, cols, y, yw, x, xw, descriptor=None):
        if descriptor is None:
            metadata = ((y - yw, y), (x - xw, x))
        else:
            metadata = ((descriptor, descriptor + 2),)
            if y + rows * yw < x:
                metadata += ((y + rows * yw, x),)
        return ((values, values + rows * cols), (y, y + rows * yw), (x, x + cols * xw), metadata)

    for values in (published["values"], sibling["values"]):
        yield ranges(
            values,
            published["rows"],
            published["columns"],
            published["row_axis"],
            1,
            published["column_axis"],
            1,
        )
    for values, rows, cols, y, yw, x, xw, _sites in literal["groups"]:
        yield ranges(values, rows, cols, y + yw, yw, x + xw, xw)
    for entry in selected.get("grids", []):
        y, x = entry["axes"]
        for values in entry["data"]:
            yield ranges(values, y["count"], x["count"], y["header"] + 1, 1, x["header"] + 1, 1)
    for wrapper in wrappers["wrappers"]:
        for caller in wrapper["cases"]:
            for desc, rows, cols, y, yw, x, xw, values in caller["grids"]:
                yield ranges(values, rows, cols, y, yw, x, xw, desc)


def overlap(a, b):
    return max(a[0], b[0]) < min(a[1], b[1])


def curve_ranges(software, rom):
    """Contiguous count, points and values of catalogued compact 1D curves."""
    catalog = json.loads((ROOT / "data/maps" / (software + ".json")).read_bytes())
    curves = []
    for entry in catalog["maps"]:
        if entry["kind"] != "1D":
            continue
        axis = entry["x"]
        n = axis["n"]
        start = entry["desc"]
        if (
            entry["descriptor_format"] != "compact_u8_1d"
            or axis["dtype"] != "u8"
            or entry["dtype"] != "u8"
            or entry["shape"] != [n]
            or len(axis["stock"]) != n
            or len(entry["stock"]) != n
            or axis["addr"] != start + 1
            or entry["data"] != start + 1 + n
        ):
            raise ValueError(f"{software}: unexpected curve layout at {start:#x}")
        expected = bytes([n, *axis["stock"], *entry["stock"]])
        end = start + len(expected)
        if rom[start:end] != expected:
            raise ValueError(f"{software}: curve bytes differ at {start:#x}")
        curves.append((start, end))
    return curves


def audit(images):
    published = profiles("797_maps_2d/layout_manifest.json", "source_sha256")
    siblings = profiles("797_maps_2d/shared_axes.json", "image_sha256")
    literals = profiles("797_grid_axes/bindings.json", "sha256")
    selected = profiles("797_grid_selector/grids.json", "sha256")
    wrappers = profiles("797_wrapper_axes/layouts.json", "sha256")
    if not published.keys() == siblings.keys() == literals.keys() == wrappers.keys():
        raise ValueError("profile sets differ")
    if not selected.keys() <= published.keys():
        raise ValueError("unknown indexed profile")
    relatives = json.loads((REPORTS / "797_wrapper_axes/relatives.json").read_bytes())["matches"]
    word_wrappers = {
        p["sha256"]: p["signed_word_wrappers"] for p in relatives if p["sha256"] in published
    }
    totals = Counter()
    for sha, row in published.items():
        software = row["software"]
        rom = (images / (software + ".bin")).read_bytes()
        if hashlib.sha256(rom).hexdigest() != sha:
            raise ValueError(f"{software}: stock ROM differs")
        inventory = siblings[sha]
        expected = (
            inventory["aligned_calls"] - inventory["literal_pairs"] - len(wrappers[sha]["wrappers"])
        )
        if len(selected.get(sha, {}).get("grids", [])) != expected:
            raise ValueError(f"{software}: indexed lookup count differs")
        bound_sites = {row["consumer"] + 36, inventory["consumer"] + 36}
        for group in literals[sha]["groups"]:
            bound_sites.update(site[0] for site in group[-1])
        bound_sites.update(g["call"] for g in selected.get(sha, {}).get("grids", []))
        missing_sites = set()
        for wrapper in wrappers[sha]["wrappers"]:
            if wrapper["cases"]:
                bound_sites.add(wrapper["lookup_call"])
            else:
                missing_sites.add(wrapper["lookup_call"])
        if (
            bound_sites & missing_sites
            or len(bound_sites | missing_sites) != inventory["aligned_calls"]
        ):
            raise ValueError(f"{software}: lookup site coverage differs")
        helper = row["lookup_helper"]
        call = bytes([0xDA, helper >> 16]) + (helper & 0xFFFF).to_bytes(2, "little")
        for site in bound_sites | missing_sites:
            if rom[site : site + 4] != call:
                raise ValueError(f"{software}: no call to own lookup at {site:#x}")
        layouts = set(
            grid_ranges(row, siblings[sha], literals[sha], selected.get(sha, {}), wrappers[sha])
        )
        values = {v for v, _, _, _ in layouts}
        axes = {axis for _, y, x, _ in layouts for axis in (y, x)}
        metadata = {extent for _, _, _, fields in layouts for extent in fields}
        for start, end in values | axes | metadata:
            if not 0 <= start < end <= len(rom):
                raise ValueError(f"{software}: extent outside image at {start:#x}")
        curves = curve_ranges(software, rom)
        word_extents = set()
        for wrapper in word_wrappers[sha]:
            for caller in wrapper["callers"]:
                for desc, rows, cols, _, _, _, _, data in caller["grids"]:
                    end = data + 2 * rows * cols
                    if not 0 <= desc < data < end <= len(rom) or rom[desc : desc + 2] != bytes(
                        [rows, cols]
                    ):
                        raise ValueError(f"{software}: invalid word-grid descriptor at {desc:#x}")
                    word_extents.add((desc, end))
        prior = values | axes | metadata | set(curves)
        totals.update(
            word_grid_extents=len(word_extents),
            word_grid_intersections=sum(overlap(a, b) for a, b in combinations(word_extents, 2)),
            word_grid_prior_intersections=sum(overlap(w, p) for w in word_extents for p in prior),
            metadata_intersections=sum(overlap(m, a) for m in metadata for a in values | axes),
            catalog_curves=len(curves),
            curve_grid_intersections=sum(
                overlap(c, g) for c in curves for g in values | axes | metadata
            ),
            images=1,
            bound_lookup_sites=len(bound_sites),
            lookup_sites_without_descriptor=len(missing_sites),
            layouts=len(layouts),
            matrix_extents=len(values),
            axis_extents=len(axes),
            matrix_intersections=sum(overlap(a, b) for a, b in combinations(values, 2)),
            axis_intersections=sum(overlap(a, b) for a, b in combinations(axes, 2)),
            matrix_axis_intersections=sum(overlap(v, a) for v in values for a in axes),
        )
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    actual = audit(parser.parse_args().images)
    for key, value in actual.items():
        print(f"{key}: {value}")
    expected = {
        "images": 42,
        "catalog_curves": 2745,
        "word_grid_extents": 84,
        "word_grid_intersections": 0,
        "word_grid_prior_intersections": 0,
        "metadata_intersections": 0,
        "curve_grid_intersections": 0,
        "bound_lookup_sites": 1700,
        "lookup_sites_without_descriptor": 42,
        "layouts": 2065,
        "matrix_extents": 2065,
        "axis_extents": 1968,
        "matrix_intersections": 0,
        "axis_intersections": 0,
        "matrix_axis_intersections": 0,
    }
    if dict(actual) != expected:
        raise SystemExit("combined evidence differs from the published range inventory")
