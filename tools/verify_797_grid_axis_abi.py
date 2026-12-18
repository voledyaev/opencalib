"""Native boundary controls for the five Q8-producing 797 helpers used by the direct grids."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from audit_797_grid_axes import HELPERS, ROOT, sha

SCRIPTS = ROOT / "tools/ghidra"
EVIDENCE = ROOT / "data/re/797_grid_axes"


def native(headless, image):
    inventories = json.loads((EVIDENCE / "bindings.json").read_bytes())
    row, = [r for r in inventories if r["software"] == "B120EQ16"]
    data = image.read_bytes()
    if sha(data) != row["sha256"]:
        raise ValueError("expected B120EQ16 factory reference")
    sites = {}
    for group in row["groups"]:
        for call in group[-1]:
            for producers in call[-2:]:
                for site, helper in producers:
                    sites[helper] = min(sites.get(helper, site), site)
    expected, arguments = [], []
    for helper, caller in sorted(sites.items()):
        end, far, width, cached = HELPERS[helper]
        arguments.append(",".join(map(str, (caller, helper, int(far), width, int(cached)))))
        expected.append(dict(caller=caller, helper=helper, end=end, helper_sha256=sha(data[helper:end]),
                             width=width, far=far, cached=cached, passed=44 if cached else 11))
    probe = SCRIPTS / "Probe797GridAxisHelpers.java"
    parent = SCRIPTS / "Probe797Maps2d.java"
    with tempfile.TemporaryDirectory(prefix="opencalib-797-grid-abi-") as temp:
        command = [str(headless), temp, "axes", "-import", str(image.resolve()), "-readOnly",
                   "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0",
                   "-processor", "C166:LE:16:default", "-scriptPath", str(SCRIPTS),
                   "-postScript", "VerifyImage.java", str(len(data)), row["sha256"],
                   "-postScript", probe.name, *arguments]
        result = subprocess.run(command, text=True, capture_output=True, timeout=180)
    output = result.stdout + result.stderr
    observed = [(int(at), int(n)) for at, n in re.findall(r"AXIS_CONTROL (\d+) (\d+)", output)]
    if (result.returncode or "ERROR" in output or f"IMAGE {len(data)} {row['sha256']} PASS" not in output
            or observed != [(p["helper"], p["passed"]) for p in expected]):
        errors = [s for s in output.splitlines() if "ERROR" in s or "Exception" in s]
        raise ValueError("native axis checks failed\n" + "\n".join(errors[-8:]))
    sla, = (headless.resolve().parent.parent / "Ghidra").rglob("c166.sla")
    return dict(software=row["software"], sha256=row["sha256"], decoder_sha256=sha(sla.read_bytes()),
                probe_sha256=sha(probe.read_bytes()), parent_sha256=sha(parent.read_bytes()),
                controls=expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--headless", type=Path, required=True)
    parser.add_argument("--image", type=Path, default=ROOT / "images/stock_public_797/B120EQ16.bin")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = native(args.headless, args.image)
    path = EVIDENCE / "native.json"
    if args.write:
        path.write_text(json.dumps(result, indent=2) + "\n")
    elif json.loads(path.read_bytes()) != result:
        raise SystemExit("native evidence differs")
    print("Native boundary cases passed:", sum(p["passed"] for p in result["controls"]))


if __name__ == "__main__":
    main()
