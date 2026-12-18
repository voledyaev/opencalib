"""Run stock 1D caller/curve checks with the patched Ghidra C166 backend."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from build_st10_maps import CALL, INPUT, ROOT, SOFTWARE, curve_row, tables


def verify(sw, path, headless):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    proof = json.loads((ROOT / "data/re/st10_aux_sets" / (sw + ".json")).read_text())
    if (sw, digest) != (proof["software"], proof["sha256"]):
        raise ValueError(f"{sw}: image differs from the native reference")
    sites = {m.start(): m for m in CALL.finditer(data[:0x68000])}
    selected = [tab for tab in tables(data)
                if "axis" in tab and not INPUT.fullmatch(sites[tab["callsite"]][3])]
    args = []
    for tab in selected:
        site = sites[tab["callsite"]]
        addresses = (site.start(), tab["descriptor"], tab["helper"], site.end() - 4)
        args.append(",".join([*map(hex, addresses), str(tab["axis_width"])]))
    if not args or any(tab["value_width"] != 1 for tab in selected):
        raise ValueError(f"{sw}: no curves or unsupported cell width")
    with tempfile.TemporaryDirectory(prefix="opencalib-st10-curves-") as work:
        cmd = [str(headless), work, "curves", "-import", str(path), "-readOnly", "-loader", "BinaryLoader",
               "-loader-baseAddr", "0x0", "-processor", "C166:LE:16:default", "-noanalysis",
               "-scriptPath", str(ROOT / "tools/ghidra"), "-postScript", "VerifyImage.java", str(len(data)), digest,
               "-postScript", "ProbeMoveFlags.java", "-postScript", "ProbeSt10FactoryCurves.java", *args]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    log = run.stdout + run.stderr
    if (run.returncode or "ERROR" in log or f"IMAGE {len(data)} {digest} PASS" not in log
            or "RESULT 42/42 move/PSW cases passed" not in log):
        errors = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise RuntimeError(sw + ": " + "\n".join(errors[-10:]))
    rows = [list(map(int, row.split())) for row in re.findall(r"ST10_CURVE ([0-9 ]+)", log)]
    if not rows or rows != [curve_row(tab, data) for tab in selected]:
        raise ValueError(f"{sw}: mismatching native rows")
    return {"software": sw, "sha256": digest, "move_psw_controls": 42,
            "columns": ["callsite", "descriptor", "helper", "axis", "data", "axis_width", "n", "signed_values", "cases"],
            "curves": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_c166")
    parser.add_argument("--out", type=Path, default=ROOT / "data/re/st10_factory_curves")
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    for sw in args.software or SOFTWARE:
        if sw not in SOFTWARE:
            parser.error("unknown software ID")
        report = verify(sw, args.images / (sw + ".bin"), args.headless)
        (args.out / (sw + ".json")).write_text(json.dumps(report, indent=1) + "\n")
        print(f"{sw}: {len(report['curves'])} curves, {sum(row[-1] for row in report['curves'])} cases", flush=True)


if __name__ == "__main__":
    main()
