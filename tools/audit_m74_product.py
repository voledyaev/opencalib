"""Reproduce the M74 product baseline without changing files or applying edits."""
import csv
from collections import Counter
from pathlib import Path

from opencalib import core, markup, trust


def measure(directory):
    totals = Counter()
    seen = set()
    with (directory / "inventory.csv").open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            fw = core.Firmware.load(directory / row["file"])
            digest = fw.sha256()
            if digest != row["sha256"] or digest in seen:
                raise ValueError(f"Unexpected or repeated image: {row['file']}")
            seen.add(digest)
            totals["files"] += 1
            totals["matching checksum"] += fw.verify_checksum()
            params = fw.params()
            totals["files with parameter definitions"] += bool(params)
            totals["files with both standard parameters passing trust"] += (
                {p.key for p in params if not trust.needs_confirm(p.trust or trust.UNVERIFIED)}
                >= {"Ind_Vent", "Ind_FuelOff"}
            )
            functions = fw.available()
            totals["files listing sets"] += bool(functions)
            definitions = markup.functions(fw.sw_id) if functions else {}
            for key, item in functions.items():
                totals["sets listed"] += 1
                if item.get("error") or trust.needs_confirm(definitions[key].get("trust") or trust.UNVERIFIED):
                    continue
                edits = fw.plan(key)
                totals["trusted sets matching expected bytes"] += bool(edits) and not fw.check(edits)
            catalog = fw.map_catalog()
            if catalog is None:
                continue
            totals["files with catalog"] += 1
            for m in catalog.maps:
                totals["maps"] += 1
                totals["named maps"] += bool(m.name)
                if m.read_only or catalog.meta.get("read_only"):
                    totals["read-only maps"] += 1
                elif not fw.map_problems(m):
                    totals["maps passing structural edit check"] += 1
                    totals["named among those"] += bool(m.name)
                    totals["also passing purpose trust"] += not trust.needs_confirm(m.purpose_trust)
    if not seen:
        raise ValueError("Empty inventory")
    return totals


if __name__ == "__main__":
    for label, count in measure(Path(__file__).resolve().parents[1] / "images/stock_public").items():
        print(f"{label}: {count}")
