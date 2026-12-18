"""Run the native five-grid consumer controls for the I414DA01 factory image."""
import argparse
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from audit_i414_factors import ROOT, STOCK


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", type=Path, default=ROOT / "images/stock_public/I414DA01.bin")
    parser.add_argument("--headless", default=os.environ.get("GHIDRA_HEADLESS"))
    args = parser.parse_args()
    if not args.headless:
        parser.error("supply --headless or GHIDRA_HEADLESS")
    if hashlib.sha256(args.image.read_bytes()).hexdigest() != STOCK:
        parser.error("requires exact factory I414DA01")
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [args.headless, tmp, "rect", "-import", args.image.resolve(), "-readOnly",
               "-noanalysis", "-loader", "BinaryLoader", "-loader-baseAddr", "0xC00000",
               "-processor", "C166:LE:16:default", "-scriptPath", ROOT / "tools/ghidra",
               "-postScript", "VerifyI414Rect.java"]
        run = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if run.returncode or "I414_RECT_OK 1204 PASS" not in run.stdout:
        raise SystemExit(run.stdout[-3500:])
    print("I414_RECT_OK 1204 PASS")


if __name__ == "__main__":
    main()
