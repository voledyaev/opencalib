"""Differential checks of the native 797 grid wrapper, using each factory map's own descriptor."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import tempfile

from audit_797_indirect_map_sites import ROOT, digest
from audit_797_wrapper_axes import FOLDER, inventory

SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Probe797WrapperAxes.java"
PARENT = SCRIPTS / "Probe797Maps2d.java"


def verify(row, images, headless):
    software = row["software"]
    image = images / (software + ".bin")
    data = image.read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("reviewed ROM differs")
    arguments, expected = [], []
    for wrapper in row["wrappers"]:
        inner = wrapper["lookup_call"]
        lookup = data[inner + 1] << 16 | int.from_bytes(data[inner + 2:inner + 4], "little")
        common = [wrapper["entry"], inner, *wrapper["helper_pair"], lookup]
        cases = wrapper["cases"]
        if not cases:
            # The signed-byte first axis cannot be assigned to a factory caller.
            # The only descriptor used here is injected into emulator memory.
            desc = 0xb6000
            cases = [{"call": 0, "setup": 0, "grids": [[desc,4,3,desc+2,1,desc+6,1,desc+9]]}]
        for case in cases:
            for i, grid in enumerate(case["grids"]):
                selector = case.get("selector_operand", -1)
                value = i if selector != -1 else -1
                args = [case["call"], case["setup"], selector, value, *common, *grid]
                arguments.append(",".join(map(str, args)))
                expected.append([case["call"], value, grid[0], 13 if case["call"] else 6])
    with tempfile.TemporaryDirectory(prefix="797-wrapper-axis-") as work:
        command = [str(headless), work, "grid", "-import", str(image.resolve()), "-readOnly",
                   "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0",
                   "-processor", "C166:LE:16:default", "-scriptPath", str(SCRIPTS),
                   "-postScript", "VerifyImage.java", str(len(data)), row["sha256"],
                   "-postScript", PROBE.name, *arguments]
        run = subprocess.run(command, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    hits = [list(map(int, match.split())) for match in re.findall(r"GRID_WRAPPER ([0-9 -]+)", log)]
    if (run.returncode or "ERROR" in log or hits != expected
            or f"IMAGE {len(data)} {row['sha256']} PASS" not in log):
        errors = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(f"{software}: native arguments/grid differ\n" + "\n".join(errors[-8:]))
    print(software, sum(r[-1] for r in hits), flush=True)
    return {"software": software, "sha256": row["sha256"], "cases": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--software", help="check one profile against the matching evidence row")
    args = parser.parse_args()
    rows = inventory(args.images)
    if args.software:
        if args.write:
            parser.error("--write requires the complete corpus")
        rows = [r for r in rows if r["software"] == args.software]
        if not rows:
            parser.error("unknown profile")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        profiles = list(pool.map(lambda r: verify(r, args.images, args.headless), rows))
    decoder, = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    report = {"probe_sha256": digest(PROBE.read_bytes()), "parent_sha256": digest(PARENT.read_bytes()),
              "decoder_sha256": digest(decoder.read_bytes()), "profiles": profiles}
    path = FOLDER / "native.json"
    if args.write:
        path.write_text(json.dumps(report, separators=(",", ":")) + "\n")
    else:
        expected = json.loads(path.read_bytes())
        if args.software:
            expected["profiles"] = [r for r in expected["profiles"] if r["software"] == args.software]
        if report != expected:
            raise SystemExit("reviewed native wrapper results differ")


if __name__ == "__main__":
    main()
