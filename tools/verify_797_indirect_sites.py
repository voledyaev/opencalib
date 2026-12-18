"""Reproduce the C166 operand checks for the two nonliteral lookup forms."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import tempfile

from audit_797_indirect_map_sites import ROOT, OUT, digest, inventory

SCRIPTS = ROOT / "tools/ghidra"


def verify(profile, folder, headless):
    image = folder / (profile["software"] + ".bin")
    indexed = [[s["call"], s["selector_operand"], *s["data_if_selector_0_or_1"],
                s["stride_pointer"], s["stride"]] for s in profile["indexed"]]
    rows = indexed + [[s["call"]] for s in profile["wrappers"]]
    with tempfile.TemporaryDirectory(prefix="opencalib-797-operands-") as tmp:
        command = [str(headless), tmp, "audit", "-import", str(image), "-readOnly", "-loader",
                   "BinaryLoader", "-loader-baseAddr", "0", "-processor", "C166:LE:16:default",
                   "-noanalysis", "-scriptPath", str(SCRIPTS), "-postScript", "VerifyImage.java",
                   str(image.stat().st_size), profile["sha256"], "-postScript", "ProbeMoveFlags.java",
                   "-postScript", "Probe797IndirectSites.java"]
        command.extend(",".join(map(str, row)) for row in rows)
        run = subprocess.run(command, capture_output=True, text=True, timeout=200)
    log = run.stdout + run.stderr
    passed = [int(x) for x in re.findall(r"INDIRECT_SITE (\d+) 2 PASS", log)]
    if (run.returncode or "ERROR" in log or f"IMAGE 851968 {profile['sha256']} PASS" not in log
            or "RESULT 42/42 move/PSW cases passed" not in log or passed != [r[0] for r in rows]):
        raise ValueError(profile["software"] + "\n" + "\n".join(line for line in log.splitlines()
                         if any(s in line for s in ("ERROR", "Exception", "INDIRECT_SITE")))[-1800:])
    print(profile["software"], len(rows), flush=True)
    return dict(software=profile["software"], sha256=profile["sha256"], sites=passed,
                indexed_cases=2 * len(indexed), wrapper_tail_cases=2 * (len(rows) - len(indexed)),
                move_psw_cases=42)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", required=True, type=Path)
    parser.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--out", type=Path, default=OUT.with_name("operands.json"))
    parser.add_argument("software", nargs="*")
    args = parser.parse_args()
    audit = inventory(args.images)
    if audit != json.loads(OUT.read_text()):
        raise ValueError("factory survey differs")
    profiles = audit["profiles"]
    if args.software:
        requested = set(args.software)
        profiles = [r for r in profiles if r["software"] in requested]
        if len(profiles) != len(requested) or args.out.resolve() == OUT.with_name("operands.json").resolve():
            parser.error("a subset requires known software IDs and a separate --out path")
    backend = args.headless.resolve().parent.parent / "Ghidra"
    sla_files = list(backend.rglob("c166.sla"))
    if len(sla_files) != 1:
        raise ValueError("cannot uniquely identify C166 backend")
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda r: verify(r, args.images, args.headless), profiles))
    hashes = {name: digest((SCRIPTS / name).read_bytes()) for name in
              ("Probe797IndirectSites.java", "Probe797Maps2d.java", "VerifyImage.java", "ProbeMoveFlags.java")}
    report = dict(sla_sha256=digest(sla_files[0].read_bytes()), java_sha256=hashes, profiles=results)
    args.out.write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main()
