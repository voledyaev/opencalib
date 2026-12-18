"""Replay factory 2D table arguments and nodes, using the patched C166 backend.

uv run python tools/verify_st10_factory_maps.py --headless /path/to/analyzeHeadless
The enclosing task, peripheral sources and physical units are outside this model.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from build_st10_maps import CALL, ROOT, SOFTWARE, factory_sites, native_row, tables


def verify(sw, path, headless):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    reference = json.loads((ROOT / "data/re/st10_aux_sets" / (sw + ".json")).read_text())
    if digest != reference["sha256"] or reference["software"] != sw:
        raise ValueError(f"{sw}: image differs from the native reference")
    native = reference["addresses"]
    sites = {m.start(): m for m in CALL.finditer(data[:0x60000])}
    selected = factory_sites(data, tables(data), sites, native)
    if not selected:
        raise ValueError(f"{sw}: no eligible callsites")
    args = [",".join(map(hex, (t["callsite"], t["descriptor"], t["helper"],
                               sites[t["callsite"]].end() - 4))) for t in selected]
    scripts = ROOT / "tools/ghidra"
    with tempfile.TemporaryDirectory(prefix="opencalib-st10-") as directory:
        command = [str(headless), directory, "maps", "-import", str(path), "-readOnly",
                   "-loader", "BinaryLoader", "-loader-baseAddr", "0x0",
                   "-processor", "C166:LE:16:default", "-noanalysis", "-scriptPath", str(scripts),
                   "-postScript", "VerifyImage.java", str(len(data)), digest,
                   "-postScript", "ProbeMoveFlags.java", "-postScript", "ProbeSt10FactoryMaps.java", *args]
        run = subprocess.run(command, capture_output=True, text=True, timeout=600)
    log = run.stdout + run.stderr
    if (run.returncode or "ERROR" in log or f"IMAGE {len(data)} {digest} PASS" not in log
            or "RESULT 42/42 move/PSW cases passed" not in log):
        errors = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise RuntimeError(f"{sw}: native run failed\n" + "\n".join(errors[-10:]))
    rows = [list(map(int, row.split())) for row in re.findall(r"ST10_MAP ([0-9 ]+)", log)]
    expected = [native_row(tab, data) for tab in selected]
    if rows != expected:
        raise ValueError(f"{sw}: expected {len(expected)} exact native rows, found {len(rows)}")
    return {"software": sw, "sha256": digest, "move_psw_controls": 42,
            "columns": ["callsite", "descriptor", "helper", "data", "nx", "ny", "node_clamp_midpoint_and_stride_cases"],
            "tables": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_c166")
    parser.add_argument("--out", type=Path, default=ROOT / "data/re/st10_factory_maps")
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    for sw in args.software or SOFTWARE:
        if sw not in SOFTWARE:
            parser.error("unknown software ID")
        report = verify(sw, args.images / (sw + ".bin"), args.headless)
        (args.out / (sw + ".json")).write_text(json.dumps(report, indent=1) + "\n")
        print(f"{sw}: {len(report['tables'])} tables, {sum(row[-1] for row in report['tables'])} cases", flush=True)


if __name__ == "__main__":
    main()
