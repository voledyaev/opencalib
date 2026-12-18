# Bosch 797 — destinations of 669 immediate pointers

English · [Русский](CANDIDATE_CALLS.ru.md)

For 669 of 2759 structurally plausible starts, the [previous search](REFERENCES.md) found
immediate offset/page loads into r12/r13. This gives **713 sites** across 42 factory images. At
all 713 sites every byte between the load and the first CALLS was checked. Each call receives
the original pointer. All 713 lead to a different function from the original one under study,
leaving 0 unresolved sites. For 44 starts two sites load the pointer. Each such pair uses the
same target. None of these 669 structures belongs to the separate group of 97 candidates whose
first axis crosses zero.

| Equivalent target in B120EQ16 | Sites | Unique SHA/start pairs | Verified target behavior |
|---|---:|---:|---|
| 0x22C46 | 463 | 419 | Two searches with unsigned byte comparisons followed by value byte reads. |
| 0x231F0 | 140 | 140 | Both axis calls reach verified u8 helper 0x21C4A. Lookup calls 0x23590. |
| 0x238C8 | 84 | 84 | Two searches with unsigned comparisons. Code computes row and column indices and loads a byte. |
| 0x23848 | 26 | 26 | The high byte of r14 is added to r12. EXTP uses page r13. The function returns the selected byte in RL4. |

In B120EQ16, for example, the load at 0x29A5A sets start 0xB355A. CALLS at 0x29A6E passes it to
0x231F0. This actual instruction target rules out the original entry 0x231B6. In B105DQ09 the
site at 0xA3A64 loads 0xB1009 and CALLS at 0xA3A74 passes it to 0x23848. This last function
reads an indexed byte. For all 26 such starts, tracing two Q8 sources and executing every input
byte value confirmed [16 reachable elements per array](HIGH_BYTE_INDEX.md).

Tracing from the load accepts only identified writes to r14/r15 and single-instruction EXTP
prefixes before the corresponding memory reads. Any other instruction stops the trace. CFG
traversal from entry in Ghidra 12.1.4 with C166 on B120EQ16 measured bounds of four functions
and three nested calls. All body bytes were checked for each target on its respective SHA. For
0x231F0 only three CALLS address operands were normalized, with full nested target bodies
checked separately. The check establishes the local path and call target. Physical purpose,
actual reachability on a running ECU and full geometry of all 669 objects remain outside scope.

[Addresses of all sites and targets, with image SHAs](candidate_calls.json). Each sites row
contains the data start, r12 load start, CALLS address and actual target. A normal run repeats
the comparison without writing.

```sh
uv run --frozen python tools/audit_797_candidate_calls.py
```
