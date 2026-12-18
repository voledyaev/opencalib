"""Check the early R0 literal initializers and bounded stack footprints in the two index paths."""

import argparse
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_grid_axes import STARTUP
from audit_797_index_preservation import (
    FOLDER,
    ROOT,
    SCRIPTS,
    call_target,
    load,
    near,
    sha,
    transfers,
    word,
)

PROBE = SCRIPTS / "Probe797LocalFrames.java"


def check(row, headless):
    image = ROOT / "images/stock_public_797" / (row["software"] + ".bin")
    data = image.read_bytes()
    if sha(data) != row["sha256"] or data[0x258:0x268] != STARTUP:
        raise ValueError("ROM or DPP differs")
    code = data[:0xB0000]
    literals = [
        m.start() for m in re.finditer(bytes.fromhex("e6f0fee7"), code) if m.start() % 2 == 0
    ]
    if literals != [0x268, 0x318, 0x342, 0x37A]:
        raise ValueError("ordinary R0 literal initializers differ")
    a, b = row["outer_data_sites"]
    (outer,) = transfers(data, b - 38, 0, len(code))
    enter = bytes.fromhex("8890 8880 8870 8860 2802")
    if code[a - 6 : a] != bytes.fromhex("8860 2802 e00c") or code[b - 38 : b - 30] != enter[2:]:
        raise ValueError("prefix frame differs")
    # Remaining instructions of the three-save prefix up to the indexed read.
    tail = code[b - 30 : b]
    if (
        tail[:4] != bytes.fromhex("f08c f2f4")
        or tail[6:8] != bytes.fromhex("02f4")
        or tail[10:16] != bytes.fromhex("a9a4 c0a4 f2f5")
        or tail[18:] != bytes.fromhex("5c15 c084 6c45 f1e8 69e3 e00c")
    ):
        raise ValueError("unreviewed prefix")
    entry = code.rfind(enter, outer - 1800, outer)
    if (
        entry < 0
        or code[entry - 2 : entry] != bytes.fromhex("db00")
        or transfers(data, entry, 0, len(code))
    ):
        raise ValueError("outer direct ingress differs")
    row_word = word(code, outer - 94)
    col_word = word(code, outer - 70)
    if not all(0xF0000 <= near(w) <= 0xF3FFE for w in (row_word, col_word)):
        raise ValueError("counter location")
    helper, selector = call_target(code, outer - 92), call_target(code, outer - 18)
    with tempfile.TemporaryDirectory(prefix="797-frames-") as tmp:
        run = subprocess.run(
            [
                str(headless),
                tmp,
                "frames",
                "-import",
                str(image),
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
                row["sha256"],
                "-postScript",
                PROBE.name,
                str(helper),
                str(selector),
                str(outer),
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=150,
        )
    log = run.stdout + run.stderr
    if (
        run.returncode
        or "ERROR" in log
        or f"{row['sha256']} PASS" not in log
        or "LOCAL_FRAMES helper=2 selector=0" not in log
    ):
        raise ValueError(log[-3600:])
    return row["software"], entry, near(row_word), near(col_word)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--headless", type=Path, required=True)
    p.add_argument("--jobs", type=int, default=3)
    args = p.parse_args()
    rows = load(FOLDER / "index_preservation.json")["profiles"]
    with ThreadPoolExecutor(args.jobs) as pool:
        for name, entry, row, col in pool.map(lambda r: check(r, args.headless), rows):
            print(f"{name} outer {entry:05X} counters {row:05X} {col:05X}")
    print(f"{len(rows)} images, {2 * len(rows)} index paths")


if __name__ == "__main__":
    main()
