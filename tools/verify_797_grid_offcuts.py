"""Trace 320 ambiguous direct-store signatures from local direct-call entries with a C166 decoder."""
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile

from audit_797_grid_axes import ROOT, STARTUP, possible_direct_entries, sha, u16

FOLDER = ROOT / "data/re/797_grid_axes"
SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Trace797OffcutEntries.java"
RETURNS = {bytes.fromhex(v) for v in ("cb00", "db00", "fb88")}


def entry_calls(data):
    entries = defaultdict(list)
    for pos in range(0, 0xb0000 - 3, 2):
        op, arg = data[pos], data[pos + 1]
        if op == 0xda:
            target = (arg << 16) + u16(data[pos + 2:pos + 4])
        elif op == 0xca and not (arg & 14):
            target = (pos & 0xff0000) + u16(data[pos + 2:pos + 4])
        elif op == 0xbb:
            target = pos + 2 + 2 * (arg - 256 if arg >= 128 else arg)
        else:
            continue
        if 2 <= target < 0xb0000 and target % 2 == 0 and data[target - 2:target] in RETURNS:
            entries[target].append(pos)
    return entries


def local_roots(data, sites):
    calls = entry_calls(data)
    roots = {}
    for at in sites:
        pairs = []
        for entry in sorted((e for e in calls if 0 <= at - 2 - e <= 8192), reverse=True):
            pairs.extend((1, entry, src) for src in calls[entry][:2])
        for entry in range(at - 2, max(2, at - 3072), -2):
            if data[entry - 2:entry] not in RETURNS or data[entry:entry + 2] != bytes.fromhex("8890"):
                continue
            pointers = re.finditer(re.escape(struct.pack("<I", entry)), data)
            pointer = next((m.start() for m in pointers if m.start() % 2 == 0), None)
            pairs.append((2 if pointer is not None else 3, entry, pointer or 0))
        roots[at] = pairs
    region = {e for at in sites for e in range(at - 192, at, 2)}
    direct = possible_direct_entries(data, region)
    for at in sites:
        for entry in sorted((e for e in direct if at - 192 <= e <= at - 2), reverse=True):
            roots[at].extend((4, entry, src) for src in direct[entry][:3])
    return {at: sorted(options, key=lambda p: (p[0], -p[1], p[2]))
            for at, options in roots.items()}


def profile(row, images, headless):
    sw = row["software"]
    image = images / (sw + ".bin")
    data = image.read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("factory image differs")
    evidence = row["other_possible_stores"]
    sites = {v[2] for v in evidence}
    # Also resolve the source of the one encoded inbound branch in B122HR91.
    sites.update(source for hit in evidence for source in hit[-1])
    roots = local_roots(data, sites)
    lines = []
    for at in sorted(sites):
        fields = [f"{kind},{entry},{origin}" for kind, entry, origin in roots[at]]
        lines.append(" ".join([str(at), *fields]))
    with tempfile.TemporaryDirectory(prefix="797-local-boundaries-") as work:
        path = Path(work) / "windows.txt"
        path.write_text("\n".join(lines) + "\n")
        cmd = [str(headless), work, "grid", "-import", str(image.resolve()), "-readOnly",
               "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0",
               "-processor", "C166:LE:16:default", "-scriptPath", str(SCRIPTS),
               "-postScript", "VerifyImage.java", str(len(data)), row["sha256"],
               "-postScript", PROBE.name, str(path)]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=210)
    log = run.stdout + run.stderr
    found = []
    for record in re.findall(r"LOCAL_TRACE (.*?) \(GhidraScript\)", log):
        at, enclosing, alternative, *trail = record.split()
        trace = [] if trail == ["none"] else [*map(int, trail[:6]), trail[6]]
        found.append([int(at), enclosing, alternative, *trace])
    if (run.returncode or "ERROR" in log or [s[0] for s in found] != sorted(sites)
            or f"IMAGE {len(data)} {row['sha256']} PASS" not in log):
        errors = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(f"{sw}: local decode error\n" + "\n".join(errors[-5:]))
    print(sw, sum(len(s) > 3 for s in found), "/", len(sites), flush=True)
    return {"software": sw, "sha256": row["sha256"], "windows": found}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = [r for r in json.loads((FOLDER / "bindings.json").read_bytes()) if r["other_possible_stores"]]
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda r: profile(r, args.images, args.headless), rows))
    decoder, = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    selected = json.loads((ROOT / "data/re/797_grid_selector/grids.json").read_bytes())["profiles"]
    indexed = {(r["sha256"], hit[2]) for r in selected for hit in r["other_possible_stores"]}
    direct = {(r["sha256"], hit[2]) for r in rows for hit in r["other_possible_stores"]}
    if not indexed <= direct:
        raise ValueError("indexed-grid signatures contain a site outside this audit")
    report = {"script_sha256": sha(PROBE.read_bytes()), "decoder_sha256": sha(decoder.read_bytes()),
              "direct_windows": len(direct), "also_indexed": len(indexed), "profiles": results}
    path = FOLDER / "local_boundaries.json"
    if args.write:
        path.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    elif json.loads(path.read_bytes()) != report:
        raise SystemExit("reviewed local-boundary traces differ")


if __name__ == "__main__":
    main()
