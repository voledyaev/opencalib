"""Resolve the local bit predicates selecting a pair of M74 coolant reference RPM curves."""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from audit_m74_rpm_curves import ROOT, check, m74grids
from derive_misfire_params import Img, derive_fuel_off


def checked_bit(rom, pc, opcode, destination):
    if (
        rom[pc] != opcode
        or rom[pc + 1] >= 128
        or rom[pc + 3] & 15
        or pc + 4 + 2 * struct.unpack_from("b", rom, pc + 2)[0] != destination
    ):
        raise ValueError("unexpected condition or branch target in RPM selector")
    return [0xFD00 + 2 * rom[pc + 1], rom[pc + 3] >> 4]


def selection(rom: bytes, reference: list[int]) -> dict | None:
    """Return local flags [RAM word, bit] and both file offsets; the caller verifies image identity."""
    if len(reference) == 2:
        return None
    if len(reference) != 3:
        raise ValueError("expected one or two verified RPM reference setups")
    _, first, second = reference
    if first < 8 or first % 2 or second != first + 20 or second + 18 > len(rom):
        raise ValueError("unaligned or incomplete RPM selector")
    a = checked_bit(rom, first - 8, 0x8A, first)
    b = checked_bit(rom, first - 4, 0x9A, second)
    if (
        a == b
        or rom[first + 16 : first + 19] != bytes.fromhex("f094 0d")
        or first + 20 + 2 * struct.unpack_from("b", rom, first + 19)[0] != second + 18
        or rom[second + 16 : second + 18] != bytes.fromhex("f094")
    ):
        raise ValueError("unverified common result register or join")
    primary, alternate = m74grids.rpm_curves(rom, reference, "")
    return {"flags": [a, b], "any_set": primary["data"], "both_clear": alternate["data"]}


# Independent native execution of just the two flag tests, descriptor MOVs, both result moves
# and the join. The existing larger reference audit covers the common downstream calculation.
NATIVE = """
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
public class M74RpmChoiceProbe extends GhidraScript {
    int w(long addr) throws Exception { return getShort(toAddr(addr)) & 65535; }
    void bit(EmulatorHelper e, int word, int bit, boolean set) {
        byte[] b=e.readMemory(toAddr(word),2);
        int value=(b[0]&255)|((b[1]&255)<<8);
        value=set ? value|(1<<bit) : value&~(1<<bit);
        e.writeMemory(toAddr(word), new byte[]{(byte)value,(byte)(value>>8)});
    }
    @Override public void run() throws Exception {
        int cases=0;
        for (int row=0;row<112;row++) {
            long base=0xc00000L+64*row;
            for (int flags=0;flags<4;flags++) {
                EmulatorHelper e=new EmulatorHelper(currentProgram);
                try {
                    e.writeMemory(toAddr(0xfd00),new byte[256]);
                    e.writeRegister("PSW",0);
                    bit(e,w(base+48),w(base+50),(flags&1)!=0);
                    bit(e,w(base+52),w(base+54),(flags&2)!=0);
                    e.writeRegister(e.getPCRegister(),base);
                    int calls=0;
                    for (int i=0;i<8;i++) {
                        long pc=e.getExecutionAddress().getOffset();
                        int off=(int)(pc-base);
                        if (off==46) break;
                        if (off==12 || off==32) {
                            // Both temperature loads and CALLS checked in Python from their ROM.
                            // Give each callee result its own marker regardless of equal tables.
                            if ((e.readRegister("r12").intValue()&65535)!=w(base+(flags==0?58:56)))
                                throw new Exception("descriptor mismatch");
                            e.writeRegister("r4",off==12 ? 1000 : 2300);
                            e.writeRegister(e.getPCRegister(),pc+12);
                            calls++;
                            continue;
                        }
                        if (!(off==0 || off==4 || off==8 || off==24 || off==26 || off==28 || off==44))
                            throw new Exception("invalid offset "+off);
                        if (getInstructionAt(toAddr(pc))==null) disassemble(toAddr(pc));
                        if (!e.step(monitor)) throw new Exception(e.getLastError());
                    }
                    if (e.getExecutionAddress().getOffset()!=base+46 || calls!=1 ||
                        (e.readRegister("r9").intValue()&65535)!=(flags==0 ? 2300 : 1000))
                        throw new Exception("wrong branch at row "+row+" flags="+flags);
                    cases++;
                } finally {e.dispose();}
            }
        }
        println("RPM_CHOICE_OK "+cases);
    }
}
"""


def native(headless, fixtures):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "M74RpmChoiceProbe.java").write_text(NATIVE)
        raw = root / "choices.bin"
        raw.write_bytes(fixtures)
        cmd = [
            headless,
            root,
            "rpm",
            "-import",
            raw,
            "-readOnly",
            "-noanalysis",
            "-loader",
            "BinaryLoader",
            "-loader-baseAddr",
            "0xC00000",
            "-processor",
            "C166:LE:16:default",
            "-scriptPath",
            root,
            "-postScript",
            "M74RpmChoiceProbe.java",
        ]
        result = subprocess.run(
            cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        if result.returncode or "RPM_CHOICE_OK 448 " not in result.stdout:
            raise ValueError(result.stdout[-3000:])
        print("RPM_CHOICE_OK 448")


def controls(rom, record, baseline):
    first, second = record[1:]
    for pc in [
        first - 8,
        first - 6,
        first - 4,
        first - 2,
        first - 1,
        first + 16,
        first + 18,
        first + 19,
        second + 17,
    ]:
        changed = bytearray(rom)
        changed[pc] ^= 1
        try:
            selection(changed, record)
        except ValueError:
            continue
        raise ValueError(f"accepted altered selector at {pc:#x}")
    changed = bytearray(rom)
    changed[first + 2 : first + 4], changed[second + 2 : second + 4] = (
        rom[second + 2 : second + 4],
        rom[first + 2 : first + 4],
    )
    swapped = selection(changed, record)
    if (
        swapped["flags"] != baseline["flags"]
        or swapped["any_set"] != baseline["both_clear"]
        or swapped["both_clear"] != baseline["any_set"]
    ):
        raise ValueError("swapped descriptor did not follow machine code")
    return 10


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--folder", type=Path, default=ROOT / "images/stock_public")
    parser.add_argument("--headless", default=os.environ.get("GHIDRA_HEADLESS"))
    args = parser.parse_args()
    flags, addresses, counts = Counter(), Counter(), Counter()
    fixtures = bytearray()
    seen = set()
    with (args.folder / "inventory.csv").open() as source:
        for row in sorted(csv.DictReader(source), key=lambda r: r["file"]):
            image = Img(str(args.folder / row["file"]))
            rom = image.d
            if hashlib.sha256(rom).hexdigest() != row["sha256"] or row["sha256"] in seen:
                raise ValueError(row["file"])
            seen.add(row["sha256"])
            if row["file"] == "I414DA01.bin":
                continue
            (fuel,) = derive_fuel_off(image)
            record, _ = check(image, fuel["rpm"])
            result = selection(rom, record)
            if result is None:
                counts["single"] += 1
                continue
            first, second = record[1:]
            a, b = result["flags"]
            any_set, both_clear = result["any_set"], result["both_clear"]
            flags[tuple(a + b)] += 1
            addresses[any_set, both_clear] += 1
            counts["equal"] += rom[any_set : any_set + 32] == rom[both_clear : both_clear + 32]
            counts["controls"] += controls(rom, record, result)
            header = struct.pack(
                "<6H",
                *a,
                *b,
                struct.unpack_from("<H", rom, first + 2)[0],
                struct.unpack_from("<H", rom, second + 2)[0],
            )
            fixtures.extend(
                (rom[first - 8 : second + 18].ljust(48, b"\0") + header).ljust(64, b"\0")
            )
            print(
                f"{row['file']} {a[0]:04X}.{a[1]} | {b[0]:04X}.{b[1]} "
                f"{any_set:#x} else {both_clear:#x}"
            )
    print(f"states={dict(sorted(flags.items()))} addresses={dict(sorted(addresses.items()))}")
    print(f"{len(seen)} SHA, {len(fixtures) // 64} pairs, {dict(counts)}")
    if (
        len(seen) != 120
        or len(fixtures) != 112 * 64
        or counts != {"single": 7, "equal": 24, "controls": 1120}
    ):
        raise ValueError("factory coverage changed")
    if args.headless:
        native(args.headless, fixtures)


if __name__ == "__main__":
    main()
