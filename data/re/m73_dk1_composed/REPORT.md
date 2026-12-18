# M73 oxygen sensor 1 (DK1) — continuous verification of the complete ROM edit set

English · [Русский](REPORT.ru.md)

All six I/A303CD04/CE05/CF06 images passed **618** scenarios each, consisting of 576 native and
42 MOV/PSW cases, for 3708 total. Per image, stock was positive in 18 profiles, the original
recipe in 0 and the experimental causal control in 2. These counts describe synthetic profiles
without implying ECU event rates.

**In this function, with a fixed snapshot of RAM inputs, the full set suppresses the final
FD04.1/FD1A.2 result.** The residual point at 2560 alone cannot show that permission survives
the other ROM edits. Previous isolated permission probes checked a conditional path with
injected intermediate flags. Continuous native code now computes these flags. This local
offline result leaves the complete physical DK1 system unverified.

## Reproduction

```sh
uv run python tools/verify_m73_dk1_composed.py
```

Options include --software and --headless. The same stock images, C166 patches and original
m73_consumers JSON files are required for SHA-256 checks. Each image uses a temporary read-only
import. All 60 DK1 ROM edits are checked against source bytes and loaded into emulator memory.

| I/A version | Prologue | Boundary before RETS |
|---|---|---|
| CD04 | 45A90 | 45E74 |
| CE05 | 45B1E | 45F02 |
| CF06 | 46712 | 46AF6 |

Execution covered the entire function body, prologue, epilogue and five actual interpolators,
comprising two u8→u16 curves, u8→u8, another u8→u16 and u16→u16. Explicit PC transfers replace
CALLS/RETS between caller and helper, checking each call address and using an explicit return
address stack. The model excludes the hardware CALLS stack. Native MOV instructions save and
restore local registers via r0. There are no mid-function injections.

## Why the previously permissive residual profile fails here

1. Three ROM fields 600E6/600E7/600E8 become 255. Code computes each latch's upper bound by
   saturated u8 addition with 600E5. With base=255 the upper bound is also 255. Each latch sets
   only at F402A=255 and clears at F402A<255 regardless of prior state.
2. The timer network from the earlier permission probe uses these three computed latches. When
   all three are 0, neither FD00.7 selection nor the retained extra flag C can yield timer
   permission=1.
3. Nonzero timer permission therefore requires F402A=255. Beyond the axis at this point, the
   first curve 65978 returns its final point **0**. The residual 2560 occurs at axis point 125.
   Final permission requires F4068 <= 0, which means F4068=0 for unsigned u16.
4. Another executed interpolator reads curve 659A8, fully zeroed by the set. Its consumer
   allows the next latch only when **F4068 > 0**. At equality it clears the flag and resets the
   counter regardless of the previous flag.

F4068=0 and F4068>0 are incompatible. Additional gates can further inhibit output but cannot
bypass this combination in the executed body. An extra early FD00.7 branch with zeroed ROM600E0
can also force inhibition on the first curve. It cannot clear the inhibition or weaken the
contradiction above.

This argument rests on u8/u16 types and specific native comparisons, supported by continuous
execution at the boundaries. It assumes stable RAM inputs throughout the function. The model
excludes interrupts and concurrent changes to F402A between reads.

## Observed control profiles

All other input gates are locally permissive, counters saturated and FD00.7=0. Each row
reproduces on all six images.

| Variant | F402A | F4068 | First inhibition | Timer permission | Final high latch | FD04.1 |
|---|---|---|---|---|---|---|
| stock | 125 | 2560 | 0 | 1 | 1 | 1 |
| recipe | 125 | 2560 | 0 | 0 | 1 | 0 |
| recipe | 255 | 0 | 0 | 1 | 0 | 0 |
| recipe | 255 | 1 | 1 | 1 | 1 | 0 |

The third experimental variant loads the same 60 edits and then **restores only
600E6/600E7/600E8 to stock**. At F402A=125 with F4068=1 or 2560 it yields final permission 1 in
the locally permissive profile. This causal control isolates the role of early temperature
latches. It is excluded from proposed recipes and leaves the image and source annotations
unchanged.

The control expanded 384 previous native profiles to 576, covering three variants × F402A
0/125/254/255 × F4068 0/1/2560/2561/2700/65535 × four external profiles × two initial states.
External profiles are normal enable, FD00.7=1 with sticky C=1, FD06.15=0 and FD46.10=1. The two
states specify prior latches/output 0/1, u16 counters 0/65535 and u8 counters 0/255. F4062=1200
and F403B/F402B=0. Other necessary inputs are set before the prologue and held throughout the
experiment.

An independent model checks interpolation of five curves, three temperature latches, the first
comparison, timer flag, high flag, first counter gate, FD0C.6/FD0C.3 and both final flags.
Checks cover changes to five counters, the entire RAM window F0000..F7FFF with only F40CE
expected to change, restoration of r0/r8 and local stack write bounds.

## Emulation limits and CF06 differences

CF06 has a different u8→u8 helper that preserves r6 and uses a shared epilogue. The old
audit_st10_sets misses its prologue. The new runner accepts only the exact measured prefix and
five-point descriptor at 6595A/6595F. The original shared audit remained unchanged. The native
helper ran and was compared with an independent model including its outputs and caller
counters.

In the u16→u16 helper the installed C166 model uses special userop c166_switch_load for MOV
r2,[r2]. The probe implements this exact ROM load only at the verified address helper+5E,
checking the opcode and following EXTP/MOV/MOV/SUB sequence. MOV flags are unused until SUB.
The result and subsequent comparisons are independently checked. This local callback models one
specific instruction. Full C166 emulation remains unverified. The Ghidra installation and
language were unchanged.

## Product implications

The note that “the set changes permission unevenly” comes from isolated injected sections. To
avoid presenting it as a conclusion about the full set, use the following wording.

> The full set suppresses the tested permission function during continuous execution with
stable RAM inputs. The complete effect of disabling DK1 on the ECU remains unverified. The
residual map point alone cannot establish that permission persists.

This work does not justify marking all functions as semantically verified. The local
contradiction addresses a specific gap involving early gates. The wider DK1 loop still requires
analysis of other consumers of the edits (including curve 66914), actual input sources and
updates, and external writes and consumers of the results. Hardware behavior, interrupts, call
frequency and physical units remain unverified. Shared files, source annotations, DB and images
were unchanged. Current pytest results were 132 passed and no skips. The runner compiles and
the whitespace check passed.
