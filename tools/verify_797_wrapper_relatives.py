"""Execute the normal mixed-axis wrapper ABI on both 512 KiB related external ROMs."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_wrapper_relatives import EXTERNAL, FOLDER, ROOT, digest

SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "Probe797ExternalMixedGrid.java"


def profile(row, folder, headless):
    sw = row["software"]
    image = folder / (sw + ".bin")
    data = image.read_bytes()
    if digest(data) != row["sha256"]:
        raise ValueError("external file mismatch")
    args = [row["sha256"], str(row["dpp_start"] + EXTERNAL)]
    expected = []
    for w in row["mixed_wrappers"] + row["signed_word_wrappers"]:
        signed = w in row["signed_word_wrappers"]
        entry, gridcall = w["entry"], w["lookup_call"]
        end = data.index(b"\xdb\x00", gridcall + 4, gridcall + 14) + 2
        for site in w["callers"]:
            for d, nr, nc, ra, rw, ca, cw, values in site["grids"]:
                seq = [EXTERNAL + off for off in (site["call"], entry, end, gridcall, *w["inner"])]
                seq += [
                    d + EXTERNAL,
                    nr,
                    nc,
                    ra + EXTERNAL,
                    rw,
                    ca + EXTERNAL,
                    cw,
                    values + EXTERNAL,
                    int(signed),
                ]
                args.append(",".join(map(str, seq)))
                expected.append(
                    [site["call"] + EXTERNAL, d + EXTERNAL, 2 * (nr + 2) * nc if signed else 10]
                )
    with tempfile.TemporaryDirectory(prefix="797-external-grid-") as temp:
        cmd = [
            str(headless),
            temp,
            "mixed",
            "-import",
            str(image.resolve()),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            "0x800000",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            PROBE.name,
            *args,
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    cases = [list(map(int, s.split())) for s in re.findall(r"EXTGRID ([0-9 ]+)", log)]
    if (
        run.returncode
        or "ERROR" in log
        or cases != expected
        or f"EXTIMAGE {row['sha256']}" not in log
    ):
        errors = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(f"{sw}: native wrapper mismatch\n" + "\n".join(errors[-9:]))
    return {"software": sw, "sha256": row["sha256"], "cases": cases}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    audit = json.loads((FOLDER / "relatives.json").read_bytes())
    rows = [r for r in audit["matches"] if r["base"] == EXTERNAL]
    with ThreadPoolExecutor(max_workers=2) as pool:
        profiles = list(pool.map(lambda row: profile(row, args.images, args.headless), rows))
    (decoder,) = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    result = {
        "probe_sha256": digest(PROBE.read_bytes()),
        "parent_sha256": digest((SCRIPTS / "Probe797Maps2d.java").read_bytes()),
        "decoder_sha256": digest(decoder.read_bytes()),
        "profiles": profiles,
    }
    path = FOLDER / "relatives_native.json"
    if args.write:
        path.write_text(json.dumps(result, separators=(",", ":")) + "\n")
    elif result != json.loads(path.read_bytes()):
        raise SystemExit("reviewed external grid evidence differs")
    print("wrapper compositions", sum(c[-1] for r in profiles for c in r["cases"]))


if __name__ == "__main__":
    main()
