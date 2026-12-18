# I/A327 · continuous misfire paths in nine local images

English · [Русский](REPORT.ru.md)

**All 2925 native cases and 378 CPU controls passed, totaling 3303 across nine images.**
Source, database and product trust remain unchanged. These results establish no off recipe or
hardware effect.

| Subgroup | Software | Native / CPU per image | Characteristics |
| --- | --- | --- | --- |
| Late,4 | I327RC07,A327RC07,I327RD08,A327RD08 | 435 /42 | Window bits followed by curve/gates and joint decision. RC07 helpers 150/142B, RD08 166/158B |
| Early,5 | I327RA01,I327RA02,I327RB06,A327RA02,A327RB06 | 237 /42 | Direct threshold branches, reordered gates and final old-state barrier update. Complete helpers 142/150B |

Shared tools include `tools/verify_m73_327_composed.py`,
`tools/ghidra/ProbeM73327Composed.java` and `native_layouts.json` with per-image
factory/full-body/descriptor/axis/data guards. Omitting `--software` checks all nine. Each
native JSON preserves its SHA values, listings, controls and transitions. A smoke test
confirmed that `--inspect` writes a separate file and preserves native evidence.

[EARLY_REPORT.md](EARLY_REPORT.md) covers early versions and differences including signed ROM
gates, additional consumers and byte-level relocations. The detailed findings below apply
independently to four late images. Extrapolation to early versions would require separate
verification.

## RC07/RD08 investigation

Continuous CFG execution covered I327RC07 `0x2C454..0x2C546`, including the original
interpolator call. Extending execution back to `0x2C3DC` allowed actual code to compute r8.12
and another original curve to compute r8.11. Execution between source, window, gap and joint
involved no injections or manual PC jumps. Only explicit CALLS/RETS bridges remain.

Reproduced on **I327RC07, A327RC07, I327RD08, A327RD08** using individual operands and
full-body guards. Each passed **435 native cases and 42 CPU controls**, totaling 1908 checks.
Each run covered 336 window→gap→joint cases, 96 with the r8.12 source and 3 consecutive calls.
No product off recipe was proposed. Source, database and trust remain unchanged.

## Boundaries and image binding

| Software | Source entry | Window | Joint | Stop, exclusive | Curve helper gap | Curve helper source |
| --- | --- | --- | --- | --- | --- | --- |
| I327RC07 / A327RC07 | 2C3DC | 2C41C | 2C546 | 2C626 | 55D66..55DFC | 2FE1C..2FEAA |
| I327RD08 / A327RD08 | 2C598 | 2C5D8 | 2C702 | 2C7E2 | 4B1C8..4B26E | 2FF60..2FFFE |

Addresses are hexadecimal with exclusive helper ends. The main CFG covers 522 bytes/154
instructions, expanding to 586 bytes/174 instructions with the source prefix. Direct branches
and fallthrough define the reachable CFG of each helper through **all three RETS**. Computed
flow or unexpected CALLS cause rejection. RC07 helpers span 150 and 142 bytes with 66 and 62
instructions. RD08 helpers span **166 and 158 bytes** with 70 and 66 instructions. These
complete bodies extend beyond 128-byte windows. No equality between RD08 and RC07 helpers is
assumed.

Complete decoding does not imply execution of every path. The final suite executed 279 unique
instructions on RC07 and 287 on RD08. Calls use verified per-image CALLS targets without
modeling the hardware call stack. The top-level function prologue and epilogue lie outside the
executed range. The range covers only part of the function.

For each version `native_layouts.json` records SHA values for the factory image, full main and
source-main bodies, both complete helpers, descriptors, axes and data. Each run checks these
ranges, inventory SHA, actual CALL operands and descriptor/caller uniqueness. Each image's JSON
contains a listing checked byte for byte against the file.

| Software | Factory SHA256 |
| --- | --- |
| I327RC07 | fa2960897468e6909f2f49ca68f15694a2f25d70d41323abdfe0e9de55bcf457 |
| A327RC07 | 5383e66d31865ef58ca1e817086d1076fbb1969123c3593187b95b33bf566ee0 |
| I327RD08 | 943c992b699b0072723b602e3b895468da7b421befb7d8e41c193b9a9f472e1b |
| A327RD08 | 967bc5b4ca5918cfaa6af12db54a486cd5117c344ef94c4afe0101503f48b8dd |

## Gap behavior

The window retains r8.14=(F4062<5500), r8.15=(F4062>600). Code in the gap has the following
dependencies.

- Signed comparison of r9 with ROM u16 `601EC=1200` sets r8.13. Main cases set r9 to 0 or 1200
  before entry. The full origin of r9 outside the source probe remains open.
- Descriptors RC07 `2AF80` and RD08 `2B13C` use count=16, u8 axis `65239`, u16 values `692E6`.
  X comes from RAM F402A. Values are 1800,1632,1518,1446,1380,1326,1272,1230 followed by 1230
  throughout. Physical meaning remains unknown.
- The lookup, F4068, F402D, FD04.7, FD12.6, F445E.0 and FD10.4 recompute FD1C.11. With other
  gates enabled the test requires `lookup<F4068`. Equality fails.
- Comparison of counter RC07 A148 / RD08 A14A with ROM byte `606EF=50`, r8.10 and local flag.7
  determine local flag.4.
- Code loads ROM byte `601F6=10` into r12 before the joint decision.

Local flags reside at FD8E on RC07 and FD90 on RD08. The joint decision writes inhibit to local
flag.5 and copies it to FD1C.12. The joint counter resides at A14A on RC07 and A14C on RD08.
All four late images use F48E4 as the reason byte. This address serves another role in early
versions.

## Window bypass

I327RC07 tests r8.12 at `2C536`, then FD8E.6 at `2C53A`. For `r8.12=1 && FD8E.6=0` the
following path runs.

1. `2C53E` writes counter A14A=10 from ROM `601F6`.
2. `JMPA 2C542→2C59C` skips the initial joint gates including r8.14/.15.
3. `2C59C` clears FD8E.5 and then FD1C.12.

RD08 uses equivalent operands at counter A14C and FD90.6/.5. Across 336 cases the bypass
cleared local inhibit even outside the window and with FD04.7=1. Local flag.6=1 blocks bypass.
This establishes CFG behavior under the specified inputs. Reachability under normal operation
and physical misfire monitor enablement remain unverified.

## r8.12 source and sequential transition

The additional source probe starts at RC07 `2C3DC` and RD08 `2C598`. Original bit tests compute

```
r8.12 = previous FD1C.11 || FD44.10
```

Another descriptor, RC07 `2AF8A` or RD08 `2B146`, calls the source helper with count 16, u16
axis `64730` and u16 values `66EB6`. Axis points are
600,720,840,990,1170,1380,1650,1950,2310,2730,3210,3840,4530,5370,6360,7500. Values are 480 (11
points),516,796,1440,1680,1800. The result and F4068 determine r8.11, also copied to FD64.0.
This series injects neither r8.11 nor r8.12.

The 96 cases combine previous FD1C.11, FD44.10, local flag.6, FD04.7, inputs 600/601/5500 and
F4068=1230/1801. At X=75 the gap lookup returns 1230. Current FD1C.11 can drop to zero while
retained r8.12 remains one.

Three consecutive calls per image begin with previous FD1C.11, FD44.10 and local flag.6 clear.
Between calls the test modifies only external inputs F4062/F4068 and FD04.7. **RAM counters,
reason and previous flags persist.**

| Call | F4062 | F4068 | FD04.7 | New FD1C.11 | Counter after | Inhibit after | Reason |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 601 | 1801 | 0 | 1 | 20 | 0 | 88 |
| 1 | 600 | 1230 | 1 | 0 | 10 | 0 | A1 |
| 2 | 600 | 1230 | 1 | 0 | 0 | 1 | 21 |

Reason is hexadecimal. The second call inherits its enable state from the first execution
without manual r8.12/FD1C.11 injection. The third call with identical external inputs shows the
residual effect has disappeared. This measures transitions by call, leaving elapsed
milliseconds and ECU scheduling unresolved.

## Test conditions and limits

The 336-case series injects r8.10/.11/.12, r9 and the listed RAM/flags before the window.
Source cases compute r8.11/.12 through the real CFG with other inputs still set before entry.
Shared enabling inputs include F402A=5/75 (source 75),
F402D=0,F445E.0=1,F4016=255,F0456=0,F415E=0, FD12.6=0,FD10.4=0, r8.10=0, counter 20, initial
counter 50 (or 0 in the control), r15=1. Input sources and scheduling outside the entry were
not executed. The first series checks 256 bytes of flags, high RAM except reason and stack
pointer ABI. Other series establish only explicitly tested outputs.

The source u16 helper uses the previously analyzed backend operation `c166_switch_load`. The
probe uses the same targeted callback as `ProbeM73Dk1Composed`, requiring the exact PC, opcode
A8 22, full following 8-byte sequence and correct EXTP ROM region. MOV-load preserves flags.
The following SUB executes. Installed Ghidra remains unchanged. This emulator limitation
supplies no further C166 hardware validation.

For I327RC07 and I327RA01 the [downstream study](../m73_327_downstream/REPORT.md) executes each
FD44.10 writer and links the producer to P030x/P130x states. RC07 also executes the barrier
FD8E.6 writer at 2C674 beyond this probe's bounds. A write absent from the earlier span can
occur elsewhere in the function. An old summary can update monitors after new capture is
inhibited. Downstream findings exclude the remaining seven images.

Open questions include other sources of local flag.6/.7, previous r8.10, F445E.0/F402D and
other RAM inputs, callers, periods, raw event producers and DTC storage/reporting. They leave
the measured gap and transition behavior intact but rule out claims of complete disablement,
speculative off recipes or automatic transfer to RA/RB operands. See EARLY_REPORT.md for their
separate specification. Missing known xrefs cannot establish non-use.

## Reproduction

```sh
uv run python tools/verify_m73_327_composed.py
```

Only temporary projects with read-only imports are used. The combined command includes all nine
I/A327 images. The other five have a separate CFG and [EARLY_REPORT.md](EARLY_REPORT.md). The
four original results and schema are preserved. `--software I327RC07` selects one image.
`--inspect` writes a separate `*.inspect.json` without providing native evidence. Images and
original shared files remain unchanged. New data contains only normalized software IDs, SHA
values, code/calibration layouts and measured outputs.
