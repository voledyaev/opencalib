"""Verify additional exact-factory indexed Bosch tables with the patched C166 backend."""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from bosch_table_inventory import candidates, case_count, parameters, sizes
from build_m73_bosch_maps import ROOT, load_manifest


def verify(source, path, headless, only14, previous=False):
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != source["sha256"]:
        raise ValueError("factory SHA differs")
    groups, conflicts = candidates(source, data, previous=previous)
    if only14:
        groups = [group for group in groups if group[0]["shape"] == [14]]
    admitted = [table for group in groups for table in group]
    context = [source[k] for k in ("initializer","base","global_","lookup","dispatch","axis_helper","one","two")]
    context.append(int(source["family"] == "late"))
    args = [",".join(map(str,context)), *(parameters(t) for t in admitted)]
    with tempfile.TemporaryDirectory(prefix="opencalib-bosch-catalog-") as work:
        cmd = [str(headless),work,"curves","-import",str(path),"-readOnly","-loader","BinaryLoader",
               "-loader-baseAddr","0","-processor","C166:LE:16:default","-noanalysis","-scriptPath",
               str(ROOT/"tools/ghidra"),"-postScript","VerifyImage.java",str(len(data)),digest,
               "-postScript","ProbeMoveFlags.java","-postScript","ProbeM73BoschCatalog.java",*args]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=1200)
    log = run.stdout + run.stderr
    hits = [[int(k) for k in match] for match in re.findall(
        r"BOSCH_TABLE (\d+) (\d+) (\d+) (\d+) PASS", log)]
    expected = [[t["caller"]["addr"], t["descriptor"], t["data"], case_count(t)] for t in admitted]
    blocked = {}
    failed_bindings = []
    for site, descriptor, address, reason in re.findall(
            r"BOSCH_BLOCKED (\d+) (\d+) (\d+) ([^\n]+?) \(GhidraScript\)", log):
        failed_bindings.append([int(site), int(descriptor), int(address)])
        blocked[int(site)] = reason.strip()
    expected_failures = [row[:3] for row in expected if row[0] in blocked]
    expected_hits = [row for row in expected if row[0] not in blocked]
    if (run.returncode or "ERROR" in log or f"IMAGE {len(data)} {digest} PASS" not in log
            or "RESULT 42/42 move/PSW cases passed" not in log
            or failed_bindings != expected_failures or hits != expected_hits):
        errors = [line for line in log.splitlines() if "Exception" in line or "ERROR" in line]
        raise ValueError(f"{source['file']}: {len(hits)}/{len(expected)} tables; " + "\n".join(errors[-8:]))
    return {
        "sha256": digest, "software": source["software"], "file": source["file"],
        "sizes": sizes(groups), "conflicting_data": conflicts, "cpu_controls": 42,
        "columns": ["caller", "descriptor", "data", "cases"],
        "bindings": hits, "blocked": blocked,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=ROOT/"data/re/m73_bosch_catalog")
    parser.add_argument("--images", type=Path, default=ROOT/"images/stock_public_c166")
    parser.add_argument("--only14", action="store_true")
    parser.add_argument("--previous", action="store_true", help="all caller bindings for the two earlier maps")
    parser.add_argument("files", nargs="*")
    args = parser.parse_args()
    sources = load_manifest()["profiles"]
    if set(args.files) - {s["file"] for s in sources}:
        parser.error("unknown factory file")
    if args.only14 and args.previous:
        parser.error("--only14 and --previous have different research scopes")
    if args.only14:
        args.out = args.out / "only14"
    elif args.previous:
        args.out = args.out / "previous"
    args.out.mkdir(parents=True,exist_ok=True)
    for source in sources:
        if args.files and source["file"] not in args.files:
            continue
        proof=verify(source,args.images/source["file"],args.headless,args.only14,args.previous)
        target=args.out/(source["file"]+".json")
        target.write_text(json.dumps(proof,indent=1)+"\n")
        print(source["file"],len(proof["bindings"]),sum(row[3] for row in proof["bindings"]),flush=True)


if __name__ == "__main__":
    main()
