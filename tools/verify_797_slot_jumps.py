"""Resolve inline computed jump vectors in the segment of the unmatched signed-axis wrapper."""

import argparse
import json
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from audit_797_grid_axes import sha, u16
from audit_797_wrapper_axes import FOLDER, ROOT

# SCXT R1,mem; SHL R1,#3; ADD R1,#base; JMPI cc_UC,[R1].
DISPATCH = re.compile(
    bytes.fromhex("d6f1") + b"(..)" + re.escape(bytes.fromhex("5c3106f1")) + b"(..)" + bytes.fromhex("9c01"),
    re.DOTALL,
)
# From MOVBZ R3,mem to MOV mem,R3. Both conditional branches follow their
# fall-through edges on the local path to the store. No intervening write to R3.
BYTE_PATH = re.compile(
    rb"\xc2\xf3..\xe0\x02\xf4\x43..(?:\xf2\xf1..(?:\xbf\x0b|[\x5f\x6f]\x0c)\x60\x12\xea\x20..)?"
    rb"\x62\xf2..\xea\x30..$",
    re.DOTALL,
)
SCRIPTS = ROOT / "tools/ghidra"
PROBE = "Probe797SlotJumps.java"


def producers(rom, state_word):
    direct = []
    for m in re.finditer(rb"\xf6[\xf0-\xff]" + re.escape(state_word), rom[:0xB0000]):
        at = m.start()
        if at % 2:
            continue
        reg = rom[at + 1] & 15
        if reg == 3 and rom[at - 2 : at] in (bytes.fromhex("c043"), bytes.fromhex("c083")):
            direct.append([at, "movbz_register"])
        elif reg == 3 and BYTE_PATH.search(rom[at - 30 : at]):
            direct.append([at, "movbz_memory"])
        elif reg == 1 and rom[at - 4 : at - 2] == bytes.fromhex("f2f1"):
            direct.append([at, "copy", u16(rom[at - 2 : at])])
        else:
            raise ValueError(f"unclassified register store at {at:#x}")
    if not direct:
        raise ValueError("no local register store for dispatch state")
    return direct


def inspect(profile, images):
    sw = profile["software"]
    image = images / (sw + ".bin")
    rom = image.read_bytes()
    if sha(rom) != profile["sha256"]:
        raise ValueError(f"{sw}: factory image differs")
    (entry,) = [w["entry"] for w in profile["wrappers"] if not w["cases"]]
    segment = entry & ~0xFFFF
    vectors = []
    for m in DISPATCH.finditer(rom, segment, segment + 0x10000):
        if m.start() % 2:
            continue
        base = m.end()
        if u16(m[2]) != (base & 0xFFFF):
            raise ValueError(f"{sw}: vector does not start at end of jump")
        join = base + 7 * 8 + 4
        for index in range(8):
            slot = base + 8 * index
            if rom[slot : slot + 2] != bytes.fromhex("0ae0"):
                raise ValueError(f"{sw}: slot preamble at {slot:#x}")
            if index < 7 and rom[slot + 4 : slot + 8] != bytes.fromhex("ea00") + (
                join & 0xFFFF
            ).to_bytes(2, "little"):
                raise ValueError(f"{sw}: common target at {slot:#x}")
        if rom[join : join + 2] != bytes.fromhex("f6f1"):
            raise ValueError(f"{sw}: missing common store")
        # Even if a locally byte-derived state ranges above the eight defined
        # slots, its arithmetic result cannot name this calibration wrapper.
        if any(segment + ((base + 8 * state) & 0xFFFF) == entry for state in range(256)):
            raise ValueError(f"{sw}: byte-domain target matches wrapper")
        vectors.append(
            {
                "dispatch": m.start(),
                "base": base,
                "join": join,
                "state_word": u16(m[1]),
                "register_stores": producers(rom, m[1]),
            }
        )
    bounded = {
        v["state_word"] for v in vectors if all(s[1] != "copy" for s in v["register_stores"])
    }
    if len(vectors) != 3 or any(
        s[1] == "copy" and s[2] not in bounded for v in vectors for s in v["register_stores"]
    ):
        raise ValueError(f"{sw}: vector count or state provenance differs")
    return {"software": sw, "sha256": profile["sha256"], "entry": entry, "vectors": vectors}


def execute(row, images, headless):
    image = images / (row["software"] + ".bin")
    starts = [v["dispatch"] + 4 for v in row["vectors"]]
    with tempfile.TemporaryDirectory(prefix="797-inline-slots-") as tmp:
        cmd = [
            str(headless),
            tmp,
            "grid",
            "-import",
            str(image.resolve()),
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            "0",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            str(SCRIPTS),
            "-postScript",
            "VerifyImage.java",
            str(image.stat().st_size),
            row["sha256"],
            "-postScript",
            PROBE,
            *map(str, starts),
        ]
        run = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=180)
    log = run.stdout + run.stderr
    found = list(map(int, re.findall(r"INLINE_SLOTS (\d+) 8 PASS", log)))
    if (
        run.returncode
        or "ERROR" in log
        or starts != found
        or f"IMAGE {image.stat().st_size} {row['sha256']} PASS" not in log
    ):
        raise ValueError(f"{row['software']}: execution failed\n{log[-2500:]}")
    return len(found) * 8


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--images", type=Path, default=ROOT / "images/stock_public_797")
    p.add_argument("--headless", type=Path)
    p.add_argument("--jobs", type=int, default=1)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    rows = [inspect(r, args.images) for r in json.loads((FOLDER / "layouts.json").read_bytes())]
    archive = FOLDER / "inline_slots.json"
    if args.write and not args.headless:
        p.error("--write requires --headless")
    if not args.headless:
        if rows != json.loads(archive.read_bytes())["profiles"]:
            raise ValueError("recorded ROM evidence differs")
    else:
        headless = args.headless.resolve()
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            cases = sum(pool.map(lambda r: execute(r, args.images, headless), rows))
        (decoder,) = (headless.parent.parent / "Ghidra").rglob("c166.sla")
        report = {
            "profiles": rows,
            "native_cases": cases,
            "decoder_sha256": sha(decoder.read_bytes()),
            "scripts": {
                f: sha((SCRIPTS / f).read_bytes())
                for f in [PROBE, "Probe797Maps2d.java", "VerifyImage.java"]
            },
        }
        if args.write:
            archive.write_text(json.dumps(report, separators=(",", ":")) + "\n")
        elif json.loads(archive.read_bytes()) != report:
            raise ValueError("native results differ")
        print("Native slot targets:", cases)
    print("Factory profiles:", len(rows))


if __name__ == "__main__":
    main()
