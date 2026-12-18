"""Check stock header reads and the first comparisons on the two five-record ROM blocks."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_grid_axes import STARTUP, near, sha
from audit_797_indirect_grid_bases import INDEXED, register_loads
from audit_797_wrapper_axes import FOLDER, ROOT

SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797RecordHeader.java"
COMPARISONS = (
    bytes.fromhex("48512d0548522d0348532d07"),
    bytes.fromhex("48533d12"),
    bytes.fromhex("48522d0348532d06"),
)


def destination(address, code, tag):
    for i in range(0, len(code), 4):
        cmp, imm, op, displacement = code[i : i + 4]
        if cmp != 0x48 or op not in (0x2D, 0x3D):
            raise ValueError("unreviewed comparison")
        if (tag == (imm & 15)) == (op == 0x2D):
            return (
                address + i + 4 + 2 * int.from_bytes(bytes([displacement]), "little", signed=True)
            )
    return address + len(code)


def verify(profile, args):
    sw = profile["software"]
    image = args.images / (sw + ".bin")
    data = image.read_bytes()
    if sha(data) != profile["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("ROM or DPP differs")
    code = data[:0xB0000]
    pairs = {
        (m["BASE"], m["OTHER"])
        for i in register_loads(code)
        if (m := INDEXED[0].search(code[i - 40 : i]))
    }
    ((base, row),) = pairs
    stores = re.compile(rb"\xe6([\xf0-\xff])(..)\xf6\1" + re.escape(base), re.DOTALL)
    bases = sorted(
        {int.from_bytes(m[2], "little") for m in stores.finditer(code) if m.start() % 2 == 0}
    )
    if [near(b) for b in bases] != profile["physical_candidate_bases"]:
        raise ValueError("base controls differ")
    prefix = (
        b"\xf2\xf4" + row + bytes.fromhex("f0545c3500545c15f2f2") + base + bytes.fromhex("0025a852")
    )
    expected, arguments, sites = [], [], []
    for m in re.finditer(re.escape(prefix), code):
        start = m.start()
        if start % 2:
            continue
        (comp,) = [c for c in COMPARISONS if code.startswith(c, m.end())]
        sites.append([start, comp.hex()])
        for b in bases:
            arguments.append(
                ",".join(
                    map(
                        str,
                        [
                            start,
                            int.from_bytes(row, "little"),
                            int.from_bytes(base, "little"),
                            b,
                            len(comp) // 4,
                        ],
                    )
                )
            )
            for i in range(5):
                at = near(b) + 18 * i
                tag = int.from_bytes(data[at : at + 2], "little")
                expected.append([start, b, i, tag, destination(m.end(), comp, tag)])
    if {p for _, p in sites} != {c.hex() for c in COMPARISONS} or len(sites) != 3:
        raise ValueError("reviewed header consumers differ")
    with tempfile.TemporaryDirectory(prefix="797-header-") as tmp:
        cmd = [
            str(args.headless),
            tmp,
            "header",
            "-import",
            str(image.resolve()),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            "VerifyImage.java",
            str(len(data)),
            profile["sha256"],
            "-postScript",
            PROBE,
            *arguments,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    hits = [list(map(int, s.split())) for s in re.findall(r"HEADER ([0-9 ]+)", log)]
    if (
        run.returncode
        or "ERROR" in log
        or hits != expected
        or f"IMAGE {len(data)} {profile['sha256']} PASS" not in log
    ):
        raise ValueError(
            f"{sw}: header check failed " + str([s for s in log.splitlines() if "ERROR" in s])
        )
    return {"software": sw, "sha256": profile["sha256"], "sites": sites, "observations": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = json.loads((FOLDER / "indexed_grid_steps.json").read_bytes())["profiles"]
    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda p: verify(p, args), rows))
    (sla,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    files = [sla, SCRIPTS / PROBE, SCRIPTS / "VerifyImage.java", SCRIPTS / "Probe797Maps2d.java"]
    out = {"tools": {f.name: sha(f.read_bytes()) for f in files}, "profiles": results}
    path = FOLDER / "indexed_header_uses.json"
    if args.write:
        path.write_text(json.dumps(out, separators=(",", ":")) + "\n")
    elif json.loads(path.read_bytes()) != out:
        raise ValueError("report differs")
    print("profiles", len(rows), "header branches", sum(len(r["observations"]) for r in results))


if __name__ == "__main__":
    main()
