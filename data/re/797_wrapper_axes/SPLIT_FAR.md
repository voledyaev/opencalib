# Bosch 797 — separate loads of the two parts of a far pointer

English · [Русский](SPLIT_FAR.ru.md)

For 2759 [structural candidates](REFERENCES.md) checks covered pairs of immediate loads into
r12 (offset) and r13 (page) in both orders. The search permits up to 128 bytes between
instruction starts, includes both interval endpoints and checks every even offset below
0xB0000. Matching uses the full factory SHA, page 0x2C..0x2F and offset below 0x4000. A
candidate at the same address in another ROM is excluded.

The search yielded 1823 syntactic pairs. Of these, 713 were the previous adjacent r12 and r13
loads, 538 were separated loads in the same order and 572 used reverse order. **All 1110 extra
pairs failed for the same reason.** Another call intervenes between the loads and ends local
register tracing. There were 0 additional direct bindings in this window. All 713 original
sites were reproduced. None of the 1110 additional pairs points to the 97 structures whose
first axis changes sign.

Ghidra 12.1.4 with C166 decodes sequentially from the first instruction. Both decoded
instruction boundaries must agree with the identified starts. Only moves into registers and
single-instruction EXTP prefixes before reads are accepted. Overwriting an established part, a
jump, a call before the second load, an unknown state change or reaching the limit stops
verification. After the second load another 64 bytes are allowed before the start of the first
direct CALLS. Local flow starts at the detected instruction. Its reachability from ECU power-on
lies outside this study.

The 713 known factory sites serve as a positive control. Data address, load start, CALLS
address and target must match the [previous independent traversal](CANDIDATE_CALLS.md). In a
temporary B120EQ16 copy a stock r14 preparation instruction was also placed between loads at
0x29A5A. In both load orders the decoder retained the binding to CALLS 0x29A6E → 0x231F0. Two
further variants overwrote the part already loaded and stopped at the corresponding
instruction. These four transformations test the method.

JSON records hashes of the images, C166 SLA and Java probe. The traces rows contain candidate
address, load positions for r12 and r13, stop address, reason and successful call target.
Option --write rebuilds the file. A normal run verifies it. [Flows for all
images](split_far.json).

```sh
uv run --frozen python tools/audit_797_split_far.py --headless PATH/TO/analyzeHeadless
```
