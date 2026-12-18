"""Replay isolated Ghidra probes on both M74K stock images; never save firmware.

Requires existing c166fam Ghidra programs and the module patches described in
docs/REVERSE.md. Checks input hashes before running any synthetic probes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_st10_sets import audit, physical, u16
from derive_c166fam import monitors

ROOT = Path(__file__).resolve().parents[1]
DIAGNOSTIC_GATE = re.compile(
    rb"\xd7\x40\x1d\x00\xf3\xf2\x04\x33\x4a\xf1\xf8[\x06\x0e]\xea\x70..", re.S)
SIGNAL_GATE = bytes.fromhex("d7401d00f3fe2c324af7fc0f7d05")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--headless", required=True, type=Path)
    p.add_argument("--project", type=Path, default=ROOT / "ghidra_work/C166FAM")
    p.add_argument("--project-name", default="c166fam")
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_c166")
    p.add_argument("--out", type=Path, default=ROOT / "data/re/m74k_dk1_followup")
    args = p.parse_args()
    db = json.loads((ROOT / "data/markup.json").read_text())
    results = {}
    for sw in ("I428RF09", "I429RF02"):
        data = (args.images / (sw + ".bin")).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        checked = audit(data, db[sw])
        curves = checked["sets"]["dk1"]["edited_curves"]
        curve = next(c for c in curves if c["axis"] == 0x7196F)
        axes = checked["sets"]["dk1"]["edited_axes"]
        if (curve["before"] != [2700] * 8
                or curve["after"] != [0, 0, 0, 0, 0, 0, 2560, 0]
                or len(axes) != 1 or axes[0]["after"] != [9, 25, 0, 60, 81, 100, 125, 140]):
            raise ValueError("curve recipe changed: review ProbeCurve variants before replay")
        gates = [m.start() for m in DIAGNOSTIC_GATE.finditer(data) if m.start() % 2 == 0]
        signals = [m.start() for m in re.finditer(re.escape(SIGNAL_GATE), data) if m.start() % 2 == 0]
        if len(gates) != 2 or len(signals) != 1:
            raise ValueError(sw + ": ambiguous probe locations")
        mon = monitors(data)
        classified = []
        for gate in gates:
            target = (gate & 0xFF0000) | u16(data, gate + 14)
            # The skipped block's tail updates a monitor word under explicit EXTP.
            tail = data[target:target + 0x80]
            writes = list(re.finditer(rb"\xd7\x40([\x3c\x3d])\x00\x74[\xf0-\xff](..)", tail, re.S))
            states = {physical(m[1][0], u16(m[2])) for m in writes}
            if len(states) != 1:
                raise ValueError("monitor write not uniquely established")
            state = states.pop()
            index, rem = divmod(state - mon["arr"], 2)
            if rem or not 0 <= index < mon["n"]:
                raise ValueError("monitor index out of bounds")
            codes = sorted({u16(data, t + 2 * index) for t in mon["tables"]} - {0xFFFF})
            classified.append({"prefix": gate, "skip_target": target, "state": state,
                               "prefix_bytes": data[gate:gate + 16].hex(),
                               "monitor_index": index, "codes": [f"P{c:04X}" for c in codes]})
        script_args = [
            "-postScript", "VerifyImage.java", str(len(data)), sha,
            "-postScript", "ProbeBitMove.java",
            "-postScript", "ProbeBitGates.java", *map(hex, gates),
            "-postScript", "ProbeSignalGate.java", hex(signals[0]),
            "-postScript", "ProbeCurve.java", hex(curve["descriptor"]), hex(curve["helper"]),
        ]
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   "-process", sw + ".bin", "-readOnly", "-noanalysis",
                   "-scriptPath", str(ROOT / "tools/ghidra"), *script_args]
        proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        for script, expected in (("ProbeBitMove", "8/8 passed"), ("ProbeBitGates", "8/8 gate cases passed"),
                                 ("ProbeSignalGate", "8/8 signal cases passed"), ("ProbeCurve", "1024/1024 curve cases passed")):
            if proc.returncode or "ERROR" in output or f"{script}.java> RESULT {expected}" not in output:
                raise RuntimeError(sw + ": incomplete/failed probe\n" + output[-4000:])
        vectors = {name: [None] * 256 for name in ("stock", "original_recipe", "axis_only_repaired", "full_curve_zeroed")}
        for name, x, y in re.findall(r"variant=(\w+) input=(\d+) result=(\d+)", output):
            if vectors[name][int(x)] is not None:
                raise ValueError("duplicate curve observation")
            vectors[name][int(x)] = int(y)
        if any(None in v for v in vectors.values()):
            raise ValueError("missing curve observations")
        records = []
        for line in output.splitlines():
            if ".java> " in line and any(t in line for t in ("VerifyImage.java>", "ProbeBitMove.java>", "ProbeBitGates.java>", "ProbeSignalGate.java>")):
                records.append(line.split(".java> ", 1)[1].removesuffix(" (GhidraScript)  ").rstrip())
        results[sw] = {"sha256": sha, "language": "C166:LE:16:default", "script_arguments": script_args,
                       "diagnostic_gates": classified, "signal_gate": signals[0],
                       "edited_curves": curves, "observations": records, "curve_outputs": vectors,
                       "probe_cases": 1048}
        print(sw + ": 1048 probe cases passed", flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + ".json")).write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
