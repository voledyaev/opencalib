"""Measure ST10 1D cell and axis interpretation at each distinct helper in eight reviewed ROMs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from audit_st10_sets import tables

ROOT = Path(__file__).resolve().parents[1]
SOFTWARE = ("I428RF09", "I429RF02") + tuple(
    prefix + "303" + suffix for prefix in "IA" for suffix in ("CD04", "CE05", "CF06"))


def verify(sw, image, headless):
    data = image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    stock = json.loads((ROOT / "data/re/st10_aux_sets" / (sw + ".json")).read_text())
    if (sw, digest) != (stock["software"], stock["sha256"]):
        raise ValueError(f"{sw}: image differs from the native reference")
    helpers = {}
    for tab in tables(data):
        if "axis" in tab:
            helpers.setdefault(tab["helper"], []).append(tab)
    chosen = []
    for helper, group in sorted(helpers.items()):
        formats = {(t["axis_width"], t["value_width"]) for t in group}
        if len(formats) != 1:
            raise ValueError("ambiguous helper widths")
        chosen.append(min((t for t in group if 3 <= t["count"] <= 32),
                          key=lambda t: (t["count"], t["descriptor"])))
    scripts = ROOT / "tools/ghidra"
    script = scripts / "ProbeSt10CurveTypes.java"
    rows = [",".join(str(t[k]) for k in ("helper", "descriptor", "axis_width", "value_width"))
            for t in chosen]
    with tempfile.TemporaryDirectory(prefix="opencalib-types-") as work:
        args = [str(headless), work, "types", "-import", str(image.resolve()), "-readOnly",
                "-loader", "BinaryLoader", "-loader-baseAddr", "0", "-processor",
                "C166:LE:16:default", "-noanalysis", "-scriptPath", str(scripts),
                "-postScript", "VerifyImage.java", str(len(data)), digest,
                "-postScript", "ProbeMoveFlags.java", "-postScript", script.name, *rows]
        run = subprocess.run(args, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    lines = re.findall(r"CURVE_TYPE ([^\r\n(]+)", log)
    if (run.returncode or "ERROR" in log or f"IMAGE {len(data)} {digest} PASS" not in log
            or "RESULT 42/42 move/PSW cases passed" not in log or len(lines) != len(chosen)):
        errors = [line for line in log.splitlines() if "ERROR" in line or "Exception" in line]
        raise ValueError(f"{sw}: incomplete p-code run\n" + "\n".join(errors[-8:]))
    modules = list((headless.resolve().parent.parent / "Ghidra").rglob("c166.sla"))
    if len(modules) != 1:
        raise ValueError(f"{sw}: expected a single C166 module")
    decoder_sha = hashlib.sha256(modules[0].read_bytes()).hexdigest()
    probes = []
    for tab, line in zip(chosen, lines):
        fields = line.strip().split()
        helper, desc, lo, mid1, hi, hi2, mid2, lo2, below, above, division = map(int, fields[:-1])
        half = 1 << (8 * tab["value_width"] - 1)
        if ((helper, desc) != (tab["helper"], tab["descriptor"])
                or (lo, hi, hi2, lo2) != (half-4, half+4, half+4, half-4)
                or mid1 != mid2 or mid1 not in (0, half)
                or (below, above) != (11, 10 + tab["count"])):
            raise ValueError(f"{sw}: unexpected signedness witness at {helper:#x}: {fields}")
        extensions = [] if fields[-1] == "-" else fields[-1].split(",")
        probes.append(dict(helper=helper, descriptor=desc, axis_width=tab["axis_width"],
                           value_width=tab["value_width"], signed_values=mid1 == 0,
                           signed_axis=False, points=tab["count"],
                           witnesses=dict(forward=[lo, mid1, hi], reverse=[hi2, mid2, lo2],
                                          high_axis_clamps=[below, above]),
                           byte_extensions=extensions, nested_division=bool(division)))
    return dict(software=sw, sha256=digest, decoder_sha256=decoder_sha,
                script_sha256=hashlib.sha256(script.read_bytes()).hexdigest(),
                parent_sha256=hashlib.sha256((scripts / "ProbeSt10AuxSets.java").read_bytes()).hexdigest(),
                move_psw_controls=42, scope="Eight lookup inputs per distinct helper on synthetic "
                "axis/cell copies. CF06 nested arithmetic uses a bridged CALLS/RETS frame. "
                "No physical meaning, caller reachability or hardware claim.", probes=probes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_c166")
    parser.add_argument("--out", type=Path, default=ROOT / "data/re/st10_curve_types")
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    args.out.mkdir(exist_ok=True, parents=True)
    for sw in args.software or SOFTWARE:
        if sw not in SOFTWARE:
            parser.error("unknown software ID")
        report = verify(sw, args.images / (sw + ".bin"), args.headless)
        (args.out / (sw + ".json")).write_text(json.dumps(report, indent=1) + "\n")
        print(f"{sw}: {len(report['probes'])} helpers classified", flush=True)


if __name__ == "__main__":
    main()
