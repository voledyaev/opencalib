"""Decode in-context short address hits; replay the two cross-object address pairs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import tempfile

from audit_797_wrapper_references import FOLDER, ROOT, sha
from audit_797_grid_axes import possible_direct_entries
from verify_797_grid_offcuts import RETURNS, local_roots

SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Probe797WrapperReferences.java"


def word_roots(data, sites):
    roots = local_roots(data, sites)
    # Several routines save R6 at entry. Match this prologue as well as
    # the R9 form in the offcut survey; retain the return boundary and an
    # independently encoded call or linear pointer as a second witness.
    candidates = {at for pc in sites for at in range(pc - 2048, pc + 1, 2)
                  if data[at - 2:at] in RETURNS and data[at:at + 2] == bytes.fromhex("8860")}
    incoming = possible_direct_entries(data, candidates)
    for entry in candidates:
        ref = next((m.start() for m in re.finditer(re.escape(entry.to_bytes(4, "little")), data)
                    if m.start() % 2 == 0), None)
        calls = [at for at in incoming.get(entry, []) if data[at] in (0xbb, 0xca, 0xda)]
        for pc in sites:
            if 0 <= pc - entry <= 2048:
                roots[pc].extend((1, entry, at) for at in calls)
                if ref is not None:
                    roots[pc].append((2, entry, ref))
    return {pc: sorted(set(options), key=lambda p: (p[0], -p[1], p[2]))
            for pc, options in roots.items()}


def profile(row, images, headless):
    image = images / (row["software"] + ".bin")
    data = image.read_bytes()
    if sha(data) != row["sha256"]:
        raise ValueError("factory ROM differs")
    pairs = row["cross_object_pairs"]
    with tempfile.TemporaryDirectory(prefix="797-uncalled-") as work:
        if pairs:
            pair, = pairs
            args = ["objects", *map(str, pair)]
        else:
            sites = row["short_words"]
            roots = word_roots(data, sites)
            lines = []
            for at in sorted(sites):
                fields = [f"{kind},{entry},{source}" for kind, entry, source in roots[at]]
                lines.append(" ".join([str(at), *fields]))
            filename = Path(work) / "positions.txt"
            filename.write_text("\n".join(lines) + "\n")
            args = ["shifts", str(filename)]
        cmd = [str(headless), work, "refs", "-import", str(image.resolve()), "-readOnly",
               "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0",
               "-processor", "C166:LE:16:default", "-scriptPath", str(SCRIPTS),
               "-postScript", "VerifyImage.java", str(len(data)), row["sha256"],
               "-postScript", PROBE.name, *args]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    log = result.stdout + result.stderr
    mark = "ADJACENT" if pairs else "SHORT_WORD"
    records = [list(map(int, line.split())) for line in re.findall(mark + r" ([0-9 ]+)", log)]
    if (result.returncode or "ERROR" in log or [x[0] for x in records] != row["short_words"]
            or f"IMAGE {len(data)} {row['sha256']} PASS" not in log):
        details = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(f"{image.name}: native audit failed\n" + "\n".join(details[-6:]))
    return {"software": row["software"], "sha256": row["sha256"], "kind": mark, "records": records}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = [r for r in json.loads((FOLDER / "references.json").read_bytes()) if r["short_words"]]
    with ThreadPoolExecutor(max_workers=2) as pool:
        profiles = list(pool.map(lambda row: profile(row, args.images, args.headless), rows))
    sla, = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    result = {"java_sha256": sha(PROBE.read_bytes()), "parent_sha256": sha((SCRIPTS / "Probe797Maps2d.java").read_bytes()),
              "decoder_sha256": sha(sla.read_bytes()), "profiles": profiles}
    file = FOLDER / "reference_controls.json"
    if args.write:
        file.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    elif result != json.loads(file.read_bytes()):
        raise SystemExit("reviewed reference evidence differs")
    for r in profiles:
        print(r["software"], r["kind"], len(r["records"]))


if __name__ == "__main__":
    main()
