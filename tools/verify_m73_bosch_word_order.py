"""Independent raw-word difference and stride witnesses for each Bosch table shape per ROM."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from build_m73_bosch_maps import load_manifest
from verify_m73_bosch_map_groups import table_candidates

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "tools/ghidra"
PROBE = SCRIPTS / "ProbeM73BoschWordOrder.java"
PARENT = SCRIPTS / "ProbeM73BoschMapGroups.java"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(profile, images, headless):
    image = images / profile["file"]
    data = image.read_bytes()
    if hashlib.sha256(data).hexdigest() != profile["sha256"]:
        raise ValueError(f"{image.name}: expected reviewed factory image")
    tables = table_candidates(data, profile["crc_field"], profile["base"],
                              profile["axis_helper"], profile["dispatch"], full_catalog=True)
    by_shape = {}
    for table in sorted(tables, key=lambda t: (t["data"], t["caller"]["addr"])):
        shape = tuple(table["shape"])
        if min(shape) < 3:
            raise ValueError(f"{image.name}: no asymmetric two-index control for {shape}")
        by_shape.setdefault(shape, table)
    context = [profile[k] for k in ("initializer", "lookup", "dispatch", "axis_helper",
                                     "one", "two", "base", "global_")]
    context.append(int(profile["family"] == "late"))
    arguments = [",".join(map(str, context))]
    expected = []
    for shape, table in sorted(by_shape.items()):
        x_cache = table["axes"][0]["packed"]
        y_cache = table["axes"][1]["packed"] if len(shape) == 2 else 0
        nx, ny = shape[0], shape[-1] if len(shape) == 2 else 1
        site, index, desc, values = (table["caller"]["addr"], table["index"],
                                     table["descriptor"], table["data"])
        arguments.append(",".join(map(str, (site, index, desc, x_cache, y_cache, values, nx, ny))))
        expected.append([site, index, desc, values, nx, ny, 9 if ny == 1 else 14])
    with tempfile.TemporaryDirectory(prefix="opencalib-word-order-") as work:
        cmd = [str(headless), work, "lookup", "-import", str(image.resolve()), "-readOnly",
               "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0", "-processor",
               "C166:LE:16:default", "-scriptPath", str(SCRIPTS),
               "-postScript", "VerifyImage.java", str(len(data)), profile["sha256"],
               "-postScript", PROBE.name, *arguments]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    hits = [list(map(int, row.split())) for row in re.findall(r"WORD_ORDER ([0-9 ]+)", log)]
    if (run.returncode or "ERROR" in log or not hits or hits != expected
            or f"IMAGE {len(data)} {profile['sha256']} PASS" not in log):
        errors = [s for s in log.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError(f"{image.name}: native controls failed\n" + "\n".join(errors[-6:]))
    print(f"{image.name}: {len(hits)} geometries, {sum(row[-1] for row in hits)} cases", flush=True)
    return dict(file=image.name, software=profile["software"], image_sha256=profile["sha256"], rows=hits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_c166")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    profiles = load_manifest()["profiles"]
    decoder, = (args.headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    paths = [args.images / p["file"] for p in profiles]
    if args.out.resolve() in {path.resolve() for path in paths} or (args.out.exists() and any(
            path.exists() and path.samefile(args.out) for path in paths)):
        parser.error("report path must differ from the input images")
    with ThreadPoolExecutor(max_workers=2) as pool:
        snapshots = list(pool.map(lambda p: verify(p, args.images, args.headless), profiles))
    report = dict(script_sha256=sha(PROBE), parent_sha256=sha(PARENT), decoder_sha256=sha(decoder),
                  columns=["map_caller", "table_index", "descriptor", "values", "native_x",
                           "native_y_or_one", "cases"],
                  scope="One descriptor per distinct native shape per image. Initializer, map caller "
                        "and dispatch/helpers executed with injected packed axis caches and synthetic "
                        "cells. CALLS/RETS use the bounded software return stack. No hardware execution.",
                  snapshots=snapshots)
    args.out.parent.mkdir(exist_ok=True, parents=True)
    args.out.write_text(json.dumps(report, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
