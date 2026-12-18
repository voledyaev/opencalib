# B120EQ16 word sum and table selection

English · [Русский](REPORT.ru.md)

Static analysis of `0x958F0–0x95948` shows a 32-bit sum of little-endian
16-bit words. An independent calculation matched **48 of 48** stored
values at `0xB7800` and all 48 complements. This establishes the arithmetic
for the factory file. The native routine, complete ECU workflow and
hardware behavior remained untested in this round. Editor support for
797 saves and `UnsupportedECU` stayed unchanged.

## Reproduction

```sh
.venv/bin/python tools/round2_797_checksum.py
```

The script checks the size and SHA-256 of B120EQ16, opens the installed
Ghidra C166 environment read-only, matches 196 disassembly lines to
source bytes and independently sums the words in Python. All entries
and the listing are in `checksum_listing.json`. The image and shared
files stay unchanged. The Ghidra path is set in the script.

## Calculation

The code loads `87BC/87BE` into `r1/r2`. `87C2/87C4` holds the 32-bit
current address and `87CA` counts four-byte groups. At `0x95908–0x95918`
the address becomes a DPP0 page and offset, preserving the original DPP0.
The body at `0x9591E–0x95924` performs `ADD r1,[r3+]` and `ADDC r2,#0`
twice. `CMPD1` at `0x95926` controls iteration count. The routine restores
DPP0 and writes the result to `87BC/87BE`. Carry propagates into the high
word. This rules out CRC and single-byte addition for this loop.

The independent Python model starts from zero, consistent with stores
at `0x954D8/0x954DC` and `0x9558A/0x9558E`. Round 1 includes the second
pair. The model treats `FF1C` as the C166 zero register. No hardware
execution checked that assumption. The model uses no editor checksum code.

## Table

With flag `FF12.10` clear or index at least two, `0x9594A` immediately picks
`r4=3800,r5=2D`. Otherwise it checks the alternative table at `0x1E0`.
The first two ranges must be `0..3FFF` and `4000..7FFF`. Each sum plus
its complement must give `FFFFFFFF`. The factory file fails the first
test because u32 at `0x1E0` is `01E000FA` instead of zero. All these paths
therefore select `0x2D * 0x4000 + 0x3800 = 0xB7800` in static analysis.
The branches were not executed.

Each 16-byte entry holds four u32 fields, start, inclusive end, sum and
complement. The 48 entries occupy `B7800..B7AFF`. The caller uses
`(end + 1 - start) >> 2` groups of four bytes. All observed ranges are
aligned and contained in the file. Other tables still need validation.

Entry 3 covers `1C000..1FDFF` and entry 41 covers `B4000..B7F03`.
The gap between `7FFF` and `18000` is excluded, as are
`1FE00..1FFFF` and `B7F04..B7FFF`. The JSON lists the full boundaries.

Entry 41 includes the table itself. A u32 sum together with its full
complement contributes a constant `0x1FFFE` per entry to the 16-bit word
sum. Updating both consistently preserves that contribution. This is
an arithmetic property of the format. It says nothing about how an ECU
would handle an updated image.

## Limits and proposed follow-up

This round did not execute `0x958F0`, `0x9594A`, failure path `0x956F0`
or startup on an ECU. Physical ROM mapping remains unverified. The
result cannot be generalized to B103 or other 797 versions. The excerpt
starts partway through caller `0x95400`, leaving its reachability open.

The proposed next experiment was to run `0x958F0` on stock blocks and
carry and boundary controls, guard DPP0, RAM and addresses, compare
with the independent model and then check consistent correction of
the field and complement on an in-memory copy. This round stopped
before that experiment.
