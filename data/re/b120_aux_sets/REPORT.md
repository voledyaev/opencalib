# B120EQ16 effects of the full adsorber and misfire sets

English · [Русский](REPORT.ru.md)

## Findings for users

The `adsorber` set performs two distinct operations. B1D46=144→255
blocks a specific FD52.8 permission and dependent flags in the handler
examined. B9A2C=3→0 changes diagnostic **class 46**. The verified table
maps class 46 to **P0171/P0172**, rather than P0441/P0443. DK1 contains
the same edit. Neither complete purge valve deactivation nor simple
removal of the valve's DTCs describes the established effect.

The `misfire` set includes five P030x diagnostic classes, two thresholds
for specific runtime conditions and six **u8 curve values**. The full set
changes the curve output and the behavior of its native consumers.
Combining the thresholds changes timer and FD6C.7 state. These effects
on individual paths cannot establish complete deactivation of misfire
detection or all related ECU protections.

Treat set names as historical labels. Diagnostic class and hardware
function are distinct, and changing a class need not remove existing
diagnostic cache entries immediately.

## Verification and reproduction

```sh
python3 -I tools/verify_b120_aux_sets.py
```

The image SHA-256 is
`ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b`.
All 772 native cases passed, comprising 384 adsorber cases, 308 misfire
curve and consumer cases and 80 combined threshold cases. There were
42 additional MOV/PSW and 8 BMOV/BMOVN controls. Checks cover Ghidra
memory SHA, all original edit bytes and the bytes of every listed
instruction. Imports use temporary read-only C166 projects at base 0
without autoanalysis. Original images stay untouched.

Each new native probe tests the actual complete set in memory. Comparing
stock, full_recipe, classes only and non-class edits only isolates effects
associated with the non-class changes.

The callback reads actual DPP0…DPP3 SFRs on every ordinary access and
accounts for EXTP expiry. Initial DPP values 2E/2F/3C/3 are injected.
The scheduler's runtime context remains unknown. Each probe compares
all 32 KiB of XRAM F0000…F7FFF and 256 flag bytes FD00…FDFF against an
independent model and checks preservation of all four DPPs. Only listed
outputs of the current section may change within these regions. GPRs,
arithmetic SFRs and the rest of ECU memory carry no preservation guarantee.
Interrupts, physical peripherals and the engine are outside the model.

## Adsorber edits and the complete selected handler

| Field | Stock → edited | Evidence |
|---|---|---|
| B1D46 u8 | 144 → 255 | Actual CMPB and continuous handler execution |
| B9A2C, class 46 | 3 → 0 | Class base B99FE+46 and earlier native cache probes |

The class-only variant preserves the stock threshold behavior. The full
set and the non-class edit alone produce the same local effect.

### Combined native execution

The probe executes continuously from **3CF0C to RETS at 3D018/3D01C**,
stopping before RETS. It supplies no intermediate flags. The original
MOVB reads F031D. FD52.8 requires

```text
NOT FD52.6
AND F031D > B1D46
AND byte[F1054].0
AND NOT word[F3074].0
AND NOT word[F300A].0
AND (NOT FD68.14 OR NOT B1D44.0)
```

No unsigned u8 satisfies `input>255` with threshold FF. This blocks the
tested FD52.8 writer. Other writers remain possible.

The 384 cases combine four variants, inputs 143/144/145/255, six
permission profiles, two alternative FD52.7 modes and two prior output
flag sets. The profiles include a permissive input and individual blocks
by FD52.6, F1054.0, F3074.0, F300A.0 and FD68.14 with stock B1D44.0=1.

The next section derives a window for word F0FB2 from B5458/B545A
(stock 3400…5120). The probe supplies F0FB2=4000 and executes the native
F1054.1 store. Other inputs are FD36.13=1, FD4A.7=1, FD30.5=0,
FD38.3=0 and FD48.15=0. Under these conditions the produced FD52.8 also
controls FD52.9 and FD52.10. Full_recipe clears all three on this path.

**FD52.7 has an alternative condition.** F02F1>0 with FD54.2=0 sets it
even when FD52.8/9=0. In 96 full-set or non-class-only cases FD52.7
remained 1. This demonstrates an alternative runtime branch. Whether
the flag carries a final valve command is unknown.

Expected RAM writes across the section are F1054.1 and clearing F40C9.0
under the selected conditions. The rest of XRAM stays intact. Checks
include the entire FD52 word and the remaining words in the flag region.

### Shared class 46 and existing diagnostic cache

DK1 uses the same B9A2C stock and replacement bytes. These sets overlap
at one address. The previously verified native layout at BC2FC uses
**8 bytes per index** (four words). Class 46 yields `[0171,0172,0171,0171]`.

Instead of rerunning thousands of saved cache cases, this analysis uses
`797_classzero/B120EQ16.json` and `797_reply/B120EQ16.json` for the same
SHA. The first covers indices 35…39 and 46 and confirms that class 0
bypasses new activation in the tested caller. Separate cache tests show
that changing the class need not immediately remove a stored entry from
all later replies. Class 0 therefore guarantees neither physical valve
deactivation nor deletion of all prior codes.

## All 13 misfire edits

| Group | Addresses | Stock → full_recipe |
|---|---|---|
| Five classes | B9A21…B9A25 | 2 → 0 |
| Lower condition | B2126 | 12 → 255 |
| Upper condition | B2127 | 115 → 0 |
| Curve data, 6×u8 | B1046…B104B | FF,FF,FF,FF,FF,99 → C0,C0,C0,C0,C0,7F |

Classes 35…39 correspond in order to P0300, P0301, P0303, P0304 and
P0302. The probe verifies all 13 stock bytes and applies all 13 edits
in full_recipe memory.

### Complete inline curve layout for the catalog

The layout comes from **decoded instructions and execution checks**.

```text
B103F: 06                      u8 N=6
B1040: 14 23 32 4B 69 6C       N×u8 axis = 20,35,50,75,105,108
B1046: FF FF FF FF FF 99       N×u8 values = 255,255,255,255,255,153
```

The 13-byte factory guard is `061423324b696cffffffffff99`.
Header, axis and data are inline without intervening far pointers.

Helper **22590…22603** works as follows.

- r12=103F and r13=2C supply the offset and page of B103F.
- The helper uses the low byte of input r14.
- `MOVB RL1,[r12+]` loads u8 N and advances r12 to the axis.
- The axis search pointer is copied from r12. N helps locate the end.
- `ADD r12,r1` advances to the data after N axis bytes.
- EXTP r13 applies to byte reads of both axis and values.
- r4 returns the zero-extended u8 result.
- Native MULU/DIVU perform interpolation. On descending segments the
  result is `v0 - floor((v0-v1)*(x-x0)/(x1-x0))`. Inputs outside the
  range clamp to the endpoint values.

The JSON records complete helper bytes and SHA-256 in `helper_body_hex`
and `helper_body_sha256`. The prefix guard is
`f03edc4d992cf02cc021e004e005e00fdc4d496a`.

Callers **37C96** and **A437C** load the above constants into r12/r13,
execute `MOVBZ r14,[F8A0]` and call the helper at **37CA2 / A4388**.
The script verifies that both 32-byte sections through the consumer
are byte-identical. Native execution covered the first caller. Separate
scheduler reachability of the second remains unproven.

Continuous execution includes the caller, helper and F0292 comparison
through the FD40.12 write, stopping at 37CB6. An explicit return PC
models CALLS/RETS for one verified leaf helper without executing the
hardware stack. The resulting condition is

```text
FD40.12 = byte[F0292] > curve(byte[F8A0])
```

The 308 cases combine four variants, 11 inputs covering every axis node
and both interior points of the last segment, and seven F0292 boundary
values. For input=105 and F0292=193, stock and classes alone return 255
with FD40.12=0. Full_recipe and non-class edits alone return 192 with
FD40.12=1. The flag condition changes. Its physical meaning remains
unknown. The catalog can include this **one** curve with unknown purpose,
an exact helper guard and axis checks. The evidence supplies neither
new units nor a physical map name.

### Two ROM thresholds and the nearest shared RAM branch

Both sections read byte F8A0 directly.

- 495DC…495F3 produces FD6C.1 = `input < B2126`.
- 498DE…498FD/49907 produces FD6C.2 = `input > B2127` and copies the
  resulting state to bit 2 of F014A3.

After the upper section the probe enters the lower section separately,
preserving FD6C.2/F014A3. The **explicit PC transfer** leaves real call
order unproven. The lower section runs through 4961A and produces the
actual F0149E byte and FD6C.7.

```text
if lower_condition OR F014A3 != 0:
    F0149E = F00362; FD6C.7 = 1
else if F0149E > 0:
    F0149E -= 1; FD6C.7 = 1
else:
    FD6C.7 = 0
```

F014A3 starts at zero, F00362=7 and the initial counter is 0/1.
Ten boundary inputs 0, 1, 11, 12, 13, 114, 115, 116, 254 and 255 across
four variants and two counter states give 80 cases.

Full_recipe yields `input<255` and `input>0`. Their union reloads the
counter to 7 and sets FD6C.7 on every chosen input including 0 and 255.
The union mathematically covers u8. Native tests cover the listed
boundaries rather than all 256 inputs and every RAM state. FD6C.7
cannot be labeled a global misfire disable. Later history, FD6C.6 and
other caller conditions were outside scope.

## Open questions

Adsorber non-class edits affect runtime permissions. A binary switch
for the physical valve remains unproven. The next large handler starts
at 3D02C and reads FD52.10 at **3D184** to limit r9 using a RAM word or
byte. It reads FD52.9/10 at **3D1EE/3D1F2** for FD52.14. A continuous
byte-checked listing contains these instructions. Full execution and
connection to hardware remain open. These are specific subsequent
consumers to investigate. Other writers or valve commands may exist,
and the evidence does not establish a failed recipe.

For misfire, the curve data, two conditions and linked RAM and flag
outputs are confirmed. The full meaning of FD40.12, history and
protective actions, actual caller order and final ECU effect remain
unknown. M74/M74K meanings cannot be transferred to these flags.

Shared source, definitions, general project documentation, Ghidra and
images stayed unchanged. The work included no hardware validation and
created no new user recipe.
