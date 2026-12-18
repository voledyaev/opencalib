# M73 Bosch family — offline verification of the application CRC

English · [Русский](REPORT.ru.md)

All **30 local images** have an identified application CRC field. Independent calculations
matched all 30 fields and the final residue. Native execution on I373DB04 covered the byte
updater, short sequences, address masking and phase initialization. Full boot checksum
verification, startup with modified firmware and ECU hardware remain untested. Product save is
disabled for this family. The candidate is for offline review.

## Reproduction

```sh
.venv/bin/python tools/verify_m73_bosch_checksum.py
```

The runner checks all 30 files against `images/stock_public_c166/inventory.csv` (size `90000`
hex and SHA-256), separately imports I373DB04 into a read-only Ghidra C166 project and runs the
checks. It leaves images untouched. Mutations and repairs affect only RAM copies.

- `I373DB04.json` contains results for all 30 images, native results and a complete
  byte-checked listing of the representative image's CRC functions.
- `profile_guards.json` contains exact profile addresses, SHA anchors and restrictions.
- `ProbeM73BoschChecksum.java` is an isolated native probe stored alongside the result and
  loaded through the runner's scriptPath.
- `tools/m73_bosch_checksum_candidate.py` provides pure `params/verify/repair` functions
  without file operations or product registration.

## Actual CRC range and separate getlen helper

I373DB04 has its own updater at `8A554..8A58A` and a table at `30088` with 256 little-endian
u32 entries for normal CRC32 using polynomial `04C11DB7`. Some other profiles store the table
at `300C6`. All 256 entries in each of the 30 images matched the independently generated
polynomial table.

The main loop `8A61E..8A6EE` processes addresses sequentially **from 0 through field+3
inclusive**. Initialization at `8A5C8..8A61C` sets current address `E382/E384 = 0`, accumulator
`E386/E388 = FFFFFFFF` and remaining byte count `E378/E37A = field+4`. Native execution on
I373DB04 confirmed these values with four initial RAM patterns. The call to the end pointer
helper uses an explicit bridge. The bodies themselves run without modeling the hardware stack.

At addresses `8000..17FFF` the caller substitutes **a zero byte**. Elsewhere it reads a ROM
byte. Seven native boundary cases confirm this choice at `7FFF`, `8000`, `FFFF`, `17FFF`,
`18000`, `70000` and `field-1`. Masking describes observed code behavior. The hardware mapping
of this window remains unverified. Its contents in the dump do not contribute to the
application CRC.

Including the four field bytes gives expected residue `C704DD7B`. The field stores the
**big-endian 32-bit complement** of the CRC before the field. The example below is from
I373DB04.

```text
field                  8E26C
CRC before field       AB42D2D3
~CRC                   54BD2D2C
field bytes            54 BD 2D 2C
CRC through field+4    C704DD7B
```

Table words are LE and the CRC field is BE. Mixing the two produces an incorrect repair. This
is a normal (non-reflected) CRC update. Unconverted zlib CRC32 is not equivalent.

A separate helper at `8A58C..8A5B0` returns `field+4-70000`. Its counterpart in early profiles
subtracts `80000`. **This constant does not mark the start of the executed CRC phase.** CRC
initialization sets address 0. Other callers' use of the getlen helper remains unknown. It
cannot establish a calibration-only boundary and plays no role in authorizing a mutable window
in the candidate.

## Validation

Representative I373DB04:

- 2048 individual byte cases cover all 256 bytes, accumulators `0/FFFFFFFF/12345678/80000000`
  and two high-byte values for input r10.
- 32 sequences cover empty, zero, FF, `123456789`, all 256 bytes, a pattern, high bytes and an
  FF buffer with four seeds.
- **3760 native updater calls** in total were independently compared with a bit-by-bit Java
  model of the polynomial.
- Native checks cover 7 address masks and 4 phase initializations.
- The tests include 42 CPU MOV/PSW cases and 145 byte-matched listing lines.
- Updater checks cover GPR guards and preservation of DPP0..3, the CRC table and RAM window.
  Initialization compares the entire `E200..E3FF` range.

The updater and initializer stop before the final RETS. The model excludes the stack, startup,
full check schedule, call frequency, hardware flash and ECU behavior on mismatch. ZERO/ONES
SFRs are explicitly set. Buffer tests chain updater runs with explicit PC transfers in place of
hardware CALLs.

Separate checks on all 30 files covered size/SHA, a unique native updater, its complete form
allowing for table address variation, 256 table entries, field constants for each image,
residue/mask constants, profile anchors, the field and full residue. The Python calculation
uses a table read from each image. The candidate independently generates its own table. Native
updater execution covered one representative image.

**100 candidate regression cases** covered stock verification and repair, mutation and repair
against an independent model on each of the 30 files, followed by rejection of unknown sizes
and changed prefix/mask/code/table/ID/tail bytes. Inputs remain unchanged. Repair changes
exactly the four field bytes. Mutation address `72962` serves as a synthetic arithmetic
control. The test grants no general permission for user edits there across versions.

## Candidate guards and limits

The candidate recognizes only measured combinations of size, software ID at a specific
location, SHA-256 of the full CRC code section of length `19C`, exact CRC table, digest of
immutable prefix `0..6FFFF` and all bytes after `field+3`. The prefix guard includes the masked
window, rejecting changes to its dump bytes even though they do not affect the application CRC.

`0..6FFFF` is a **conservative guard region**. The boot checksum range is unknown. The CRC code
section has additional protection wherever it lies above `70000`. Changes to other bytes above
`70000` allow mathematical recalculation offline, but their status as calibration data,
correctness and eligibility remain unverified. No semantic edit window has been defined.

Application CRC also covers the prefix. This **does not establish** that correcting it is
enough after arbitrary boot/code changes. A separate boot checksum, its bounds and other
bootloader checks were outside this investigation. General M73 Bosch save therefore remains
unsupported pending separate review of the format and permitted edit addresses. The existing
C166/M73 checksum API remains unchanged. These results do not extend to the related Itelma
family.

## Measured profiles

For every row the actual application CRC starts at 0, substitutes zeros for physical reads at
`8000..17FFF` and ends at `field+3`. The separate helper subtracts the constant shown under
`getlen base`. Boot CRC limits **remain unknown** for every row. Full digests are in JSON.

| File | getlen base | CRC field | Updater | CRC table |
|---|---:|---:|---:|---:|
| A3028RA01.bin | 0x80000 | 0x8fc3c | 0x5cfc2 | 0x300c6 |
| A3028RA01_v2.bin | 0x80000 | 0x8fb3c | 0x5d8ba | 0x300c6 |
| A308DA01.bin | 0x80000 | 0x8fadc | 0x5da26 | 0x300c6 |
| A308DA02.bin | 0x80000 | 0x8fadc | 0x5da8e | 0x300c6 |
| A308DB03.bin | 0x80000 | 0x8fc0c | 0x5c9b6 | 0x300c6 |
| A308DB04.bin | 0x80000 | 0x8fc0c | 0x5c9b6 | 0x300c6 |
| A317DA02.bin | 0x80000 | 0x8fadc | 0x1fce4 | 0x300c6 |
| A317DA03.bin | 0x80000 | 0x8fadc | 0x1fce4 | 0x300c6 |
| A317DB04.bin | 0x70000 | 0x8e10c | 0x8a68a | 0x30088 |
| A373CA01.bin | 0x70000 | 0x8e42c | 0x8a766 | 0x30088 |
| A373CA02.bin | 0x70000 | 0x8e42c | 0x8a766 | 0x30088 |
| A373DA01.bin | 0x70000 | 0x8fbac | 0x8bfc2 | 0x30088 |
| A373DA02.bin | 0x70000 | 0x8fbac | 0x8bfc2 | 0x30088 |
| A373DA02_31.bin | 0x70000 | 0x8fbac | 0x8bfc2 | 0x30088 |
| A373DB03.bin | 0x70000 | 0x8e26c | 0x8a554 | 0x30088 |
| A373DB04.bin | 0x70000 | 0x8e26c | 0x8a554 | 0x30088 |
| I308DA02.bin | 0x80000 | 0x8fadc | 0x5da8e | 0x300c6 |
| I308DB03.bin | 0x80000 | 0x8fc0c | 0x5c9b6 | 0x300c6 |
| I308DB04.bin | 0x80000 | 0x8fc0c | 0x5c9b6 | 0x300c6 |
| I317DA02.bin | 0x80000 | 0x8fadc | 0x1fce4 | 0x300c6 |
| I317DA03.bin | 0x80000 | 0x8fadc | 0x1fce4 | 0x300c6 |
| I317DB04.bin | 0x70000 | 0x8e10c | 0x8a68a | 0x30088 |
| I373CA01.bin | 0x70000 | 0x8e42c | 0x8a766 | 0x30088 |
| I373CA02.bin | 0x70000 | 0x8e42c | 0x8a766 | 0x30088 |
| I373DA01.bin | 0x70000 | 0x8fbac | 0x8bfc2 | 0x30088 |
| I373DA02.bin | 0x70000 | 0x8fbac | 0x8bfc2 | 0x30088 |
| I373DA02_2.bin | 0x70000 | 0x8fbac | 0x8bfc2 | 0x30088 |
| I373DB03.bin | 0x70000 | 0x8e26c | 0x8a554 | 0x30088 |
| I373DB04.bin | 0x70000 | 0x8e26c | 0x8a554 | 0x30088 |
| I373DB04_alt.bin | 0x70000 | 0x8e26c | 0x8a554 | 0x30088 |

The next step is to review these results and the editable address policy. This line of work
covers no new ECUs or external sources.
