"""Full-image Bosch table bindings for the previously measured 1D/2D ABI."""
from collections import Counter, defaultdict
import json
from pathlib import Path

from verify_m73_bosch_map_groups import table_candidates


def candidates(source, data, *, previous=False):
    rows = table_candidates(data, source["crc_field"], source["base"], source["axis_helper"],
                            source["dispatch"], full_catalog=True)
    known = {t["data"] for t in source["maps"]}
    groups = defaultdict(list)
    for row in rows:
        if (row["data"] in known) == previous:
            groups[row["data"]].append(row)
    admitted, conflicts = [], []
    for address, bindings in sorted(groups.items()):
        # A public key is the values address. Every consumer must describe
        # the same shape, value width and axes; retain all index/call bindings.
        layouts = {(t["kind"], tuple(t["shape"]), tuple(a["descriptor"] for a in t["axes"]))
                   for t in bindings}
        if len(layouts) != 1:
            conflicts.append(address)
            continue
        admitted.append(bindings)
    return admitted, conflicts


def parameters(table):
    args = [table["caller"]["addr"], table["descriptor"], table["data"]]
    for a in table["axes"]:
        args.extend((a["caller"]["addr"], a["caller"]["size"], a["values"], a["packed"], a["count"]))
    return ",".join(map(str, args))


def sizes(groups):
    return dict(Counter("x".join(map(str, rows[0]["shape"])) for rows in groups))

def case_count(table):
    axes = [a["signed16"] for a in table["axes"]]
    nx = len(axes[0])
    gaps = [sum(b - a >= 2 for a, b in zip(axis, axis[1:])) for axis in axes]
    count = nx + gaps[0] if len(axes) == 1 else nx * len(axes[1]) + gaps[0] * gaps[1]
    return count + 2 + sum(int(a[0] > -32768) + int(a[-1] < 32767) for a in axes)


def confirmed(source, data, folder, previous):
    groups, conflicts = candidates(source, data, previous=previous)
    file = Path(folder) / ("previous" if previous else "") / (source["file"] + ".json")
    report = json.loads(file.read_text())
    if (report["sha256"] != source["sha256"] or report["file"] != source["file"]
            or report["software"] != source["software"] or report["cpu_controls"] != 42
            or report["sizes"] != sizes(groups) or report["conflicting_data"] != conflicts):
        raise ValueError("native table inventory differs from this factory image")
    blocked = {int(c) for c in report["blocked"]}
    expected = []
    admitted = []
    for group in groups:
        all_passed = True
        for t in group:
            caller = t["caller"]["addr"]
            if caller in blocked:
                all_passed = False
                blocked.remove(caller)
            else:
                expected.append([caller, t["descriptor"], t["data"], case_count(t)])
        if all_passed:
            admitted.append(group)
    if blocked or report["bindings"] != expected:
        raise ValueError("native table evidence missing or mismatched")
    return admitted
