# M73 Bosch — checking for a possible separate boot checksum

English · [Русский](REPORT.ru.md)

## Conclusion

**This investigation did not establish a separate mandatory persistent boot checksum field for
calibration or application edits.** The two additional CRC paths have identifiable purposes.

1. I373DB04, 8A6F0 calculates **the same application CRC**, switching part of the source to RAM
   and writing the result to a RAM copy of the same field.
2. A308DA01, C20…D2B is a bootloader command that computes CRC32 over **an externally specified
   range** and returns the result through a communications SFR. It makes no comparison against
   a separate factory field. There is no evidence that it is a mandatory startup self-check.

The images contain the code for both CRC paths. Neither requires missing algorithm ROM. RAM
above 100000 in the first path is a computed data source and destination. There is no evidence
of missing boot ROM there. Neither these functions nor gaps in our understanding of them
justify claiming a separate boot checksum or requiring a second checksum repair.

**Other checks may still exist** elsewhere in the software, in other modes or across the 30
profiles. The status of `full_boot_checksum_verified` stays unchanged. The outstanding
production repair task is to define permitted data and guards for immutable code. There is no
basis for inserting an unknown boot checksum algorithm.

## Reproduction and scope

```sh
python3 -I tools/verify_m73_bosch_boot.py
```

The runner checks SHA against previous profile results, imports I373DB04 and A308DA01 in
read-only/noanalysis mode at base 0 and compares each machine listing line against the file.
The new Java probe accompanies this report. The product, candidate, original annotations,
images and Ghidra installation remained unchanged.

- I373DB04 covered 4 native initialization, 4 source-selection and 4 RAM-field tail cases with
  **0** reruns of the application byte updater.
- A308DA01 covered 6 native bootloader range-query scenarios including segment 8, a segment
  boundary crossing and the known payload `123456789`.
- Each image had 42 MOV/PSW controls.
- Byte comparisons covered 1401 and 844 listing lines respectively, including repeated CFG
  lines and additional linear listings. Counts of unique executed instructions would differ.

All CPU/RAM states and peripheral RX/ready inputs in the native probes were injected. Final
hardware CALL/RETS, interrupts, actual flash/serial devices, timing and engine behavior
remained untested.

## I373DB04 — normal reset and origins of the CRC paths

The reset target comes from the first four JMPS bytes, independently of family name. It is
**202** in I373DB04 and **250** in the early A308DA01. Imposing 202 on the early image decodes
the ASCII header as instructions.

Direct transfers in I373DB04 follow reset→4000→4250→8D40E. The start of 8D40E checks GPR
arithmetic and performs paired FFFF/0000 RAM write/read tests. The listing shows the writes,
reads and test pattern comparisons themselves. It offers no evidence of a ROM digest or unknown
CRC.

Execution then follows 6FF5E→6FDE2 to the initialization list, which includes a direct CALL
6FE62→**8A5C8** to the previously studied application CRC initializer. The nearby 8A866, also
called from the list, was checked and found to initialize SFRs, flags and RAM without another
CRC algorithm.

Startup calls **18024**, which ends at its own RETS 18034. Keep the nearby entry **1803E**
distinct. The only direct CALL found to RAM CRC writer 8A6F0 is **18068**, on the path from
1803E. Surrounding operations include service calls 2FFB6 and 19EA8, clearing PSW.11 and SFR
accesses. The run excluded external call conditions for 1803E and subsequent service
operations. Indirect calls remain possible.

The static CFG traversal covered boot 0…7FFF and selected startup code 6F000…6FFFF. It reached
576 unique addresses in I373 and 574 in A308, supplemented by manual linear slices.
`OUTSIDE_AUDIT` means **outside this traversal**. The dump contains separately analyzed ROM
targets tagged this way, including 8D40E and 8A5C8. Excluded and indirect paths may still
exist.

## I373DB04, 8A6F0 — ROM/RAM source and RAM field

This is another caller of the same normal CRC32 updater **8A554** and field/length helpers
**8A5B2 / 8A58C**. It introduces no new polynomial, table or persistent field address.

### Native measurements

Execution starts after the PUSH prologue at **8A6F6→8A710**.

```text
source r14/r15 = 0
CRC r12/r13 = FFFFFFFF
remaining r2/r3 = 8E26C       # application field address, excluding its four bytes
```

The field+4 helper ran through a verified return-PC bridge. Checks covered four distinguishable
initial GPR states. The model excludes hardware PUSH/POP handling and stack behavior.

At source **715CA**, the code at 8A710…8A77D recalculates remaining and changes source to
**1015CA**. Native controls used distinguishable ROM/RAM bytes.

| Input source | Actual source read | Byte load result |
|---|---|---|
| 715C9 | 715C9 | ROM control 12 |
| 715CA | 1015CA | RAM control E7, sign-extended FFE7 |
| 1015CB | 1015CB | RAM control 12 |
| 8000 | 8000 | Control 12, **no** zero substitute |

The last row matters. This RAM writer **does not use** the 8000…17FFF zero mask verified in the
standard application CRC phase. Sharing an updater alone cannot establish equivalence between
its full result under arbitrary live RAM conditions and offline application repair. How the
service caller actually prepares the source window remains unknown.

The **8A79C→8A7F6** tail follows CRC calculation.

```text
~CRC, big-endian bytes
→ RAM 11E26C
11E26C = 100000 + (application field 8E26C - getlen base 70000)
```

Four CRC seeds, 0/FFFFFFFF/12345678/80000000, check inversion, byte order, address and
preservation of **all 128 KB of RAM at 100000…11FFFF** except those four bytes. The actual
length helper runs through a verified CALLS/RETS PC bridge. Before subsequent service actions,
the write updates the RAM field copy and leaves file offset 8E26C untouched.

The measured source switch at 715CA applies to **this caller**. It cannot define a universal
boundary for permitted calibration edits across versions. The RAM buffer contents and origin in
a specific session are runtime data absent from the factory dump. They do not indicate missing
algorithm code.

### Neighboring function 8A7FE

Function 8A7FE…8A864 again gets length `field+4`, starts at address 0, substitutes zeros for
8000…17FFF and calls the same byte updater. It returns the CRC without its own additional
stored-field comparison. This is another synchronous path for computing the existing
application CRC. It establishes no separate boot checksum field. No direct CALLs were found,
leaving indirect references and reachability open. This work did not rerun the byte updater or
application CRC across the 30 stock images.

## A308DA01 — bootloader CRC query and field requirements

The early image contains a separate table at **D2C**. All 256 LE-u32 values match byte for byte
the table independently generated from reflected polynomial **EDB88320**. This CRC32 variant
differs from the application's normal CRC32 04C11DB7. Keep the formats and purposes distinct.

The input trace identifies each source.

- Dispatcher 388…3CE receives AE from FEB2 followed by command **3B**. JMPA for this command
  leads to **C20**.
- C20 sends ACK **5A** to FEB0.
- C44/C52/C60 receive low/high/start-segment from **FEB2**. C6E/C7C/C8A receive
  low/high/end-segment. The high segment bytes are cleared.
- C94…CC6 calculates the CRC over the requested **[start,end)** with initial value FFFFFFFF and
  final inversion. The native controls use only valid nonempty queries. No conclusion extends
  to empty or invalid ranges.
- CC8/CE0/CF8/D10 output four bytes through **FEB0 in little-endian order**, waiting for
  readiness at FF6C.7/FF6E.7. D26 returns control to 368.

This fully available path makes **no comparison against a factory checksum field**. The
peripheral supplies start/end, so these are variable query inputs. They do not define fixed
boot self-check bounds. The command can cover both the boot prefix and segment 8 data. A CRC in
boot code alone does not establish a mandatory persistent repair.

### Native command verification

The full C20→368 command ran with six injected RX bytes and readiness. Tested ranges were 0…20,
250…290, 7FF0…8000, 80000…80020, 1FFFE…20007 and 20000…20009 (hex). The last two use synthetic
`123456789`, including a segment crossing, and yield **CBF43926**. In every case the ACK, all
four CRC bytes, final source pointer and table matched. Execution preserved the source and
code.

**The probe explicitly compensates for a limitation found in the installed C166 module.** Its
`RwmIndB` constructor for r0 exports a direct stack-address read and ignores EXTS. Without
correction, a query for 80000 incorrectly read bytes at address 0 in the model. This behavior
cannot be attributed to the ECU. Only for exact A920 at **CA2** with EXTS active, the probe
temporarily mirrors one byte from the actual segment source to logical r0, executes the
original MOVB with its flags and immediately restores the byte. It supports only aliases in
this specific matrix. Other aliases abort the probe. There were 50 mirrored loads in total. All
ROM bytes outside the explicitly modeled SFR window FE00…FFFF matched before and after
execution. The Ghidra installation remained unchanged. Wider r0/EXTS behavior remains
unvalidated.

A total of 258 SRVWDT instructions are modeled as no-ops by exact signature. Actual
watchdog/serial timings, interrupt handlers and physical transport are outside execution.
Native arithmetic, table reads, loop branches, RX stores and TX-byte instructions run with
injected device input and readiness.

## Recommended production scope

The previously verified candidate repair covers **application CRC** in the profile's own BE
field. This result stands. The RAM helper and host range query supply no basis for adding a
second algorithm or field. Do not introduce `boot_verified=true` without evidence covering all
checks in all modes.

Limited production repair requires separately defining permitted **data** and preserving the
boot/code/descriptor guards. The previous candidate rule to leave 0…6FFFF unchanged cannot by
itself identify a semantically valid edit window. Addresses above 70000 also contain executable
code at 8A6F0…8A864 and startup 8D40E. Automatically allowing arbitrary changes in 70000…field
would expand scope without evidence.

The next step is to review the allowlist of actual parameters and maps and extend immutable
code anchors for the production profile. A separate mandatory boot checksum remains unconfirmed
as a blocker. This grants no permission for arbitrary boot or code changes. Their checksum,
semantics and hardware behavior remain outside the measured scope.
