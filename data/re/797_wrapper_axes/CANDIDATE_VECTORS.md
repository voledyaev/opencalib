# Bosch 797 — native vectors for 174 candidates

English · [Русский](CANDIDATE_VECTORS.ru.md)

In 42 source images, checks covered 2759 addresses whose bytes fit an s8/u8 table pattern. Each
full ROM was searched for adjacent word pairs matching a candidate address from that same
image. Normal offset/page order produced 174 matches across 40 images. All 174 form slot pairs
selected by stock instructions. These descriptors fall outside the 669 addresses passed by
immediate loads. As an independent control the same method recovered 240 previously confirmed
slot selections.

At 127 sites the code loads a selector byte, multiplies it by 4, loads both pointer words into
R12/R13 and prepares coordinates. Selector values 0 and 1 yield 254 call and selection
combinations. All calls pass the descriptor to a function with two unsigned searches. Its body
was checked for each SHA. In B120EQ16 the function is at 0x22C46. For example, slots 0xBBCE4
and 0xBBCE8 point to 0xB069E and 0xB0702. Selection conditions on a running ECU remain
unverified across the 127 sites. [Addresses by SHA](candidate_vectors.json) · [Geometry checks
in the emulator](VECTOR_GRIDS_NATIVE.md)

## Reversed word order

Searching for pairs in page/offset order produced 169 matches. In 167 cases the second matching
word is the first word of a verified stock slot with the same address. A normal slot pointer
load already accounts for these bytes. Testing all three nonzero combinations of the top two
offset bits in both orders found no additional matches.

The other two matches belong to B13KSS02. At 0xB3BE8 and 0xB3CD8 adjacent words 44 and 80 give
address 0xB0050 when interpreted as page/offset. Two stock calls at 0x2E42C and 0x3B9C2 read
these words as cells in 16×6 matrices. Their descriptors are at 0xB3BA2 and 0xB3C92. In each
array the words occupy the final cell of row two and the first cell of row three. Each call ran
both selections and all 96 nodes on original and distinguishable control words, for 768 checks
in total. Every check verified the native descriptor address passed, R4 value and stack
restoration. Any additional use of the pair remains unconfirmed. [C166
probe](../../../tools/ghidra/Probe797ReverseSlotWords.java)

Run from the opencalib root with source images available and the C166 processor module
installed.

```sh
uv run python tools/audit_797_candidate_vectors.py
work=$(mktemp -d)
"$GHIDRA_HOME/support/analyzeHeadless" "$work" grids -import "$PWD/images/stock_public_797/B13KSS02.bin" -readOnly -noanalysis -loader BinaryLoader -loader-baseAddr 0 -processor C166:LE:16:default -scriptPath "$PWD/tools/ghidra" -postScript Probe797ReverseSlotWords.java
```

The probe checks the full factory SHA-256 before execution and prints `REVERSE_SLOT_WORDS 768 PASS` after all checks. These matches established no factory binding to the far procedure with
a signed axis.

## Search from callers

The reverse search starts at argument preparation and compares the full body of each target
function with the verified unsigned interpolator. This call pattern yielded 240 sites, 480
selections with indices 0 and 1 and 400 distinct descriptors across 40 images. B126ES01 and
B126ER02 have no matching sites in the checked range. The set includes all 174 previously found
tables. The 226 additional tables have a strictly increasing u8 row axis crossing 0x80. For
example, in B120EQ16 at 0xB0469 consecutive values 125 and 150 read as 125 and −106 in s8. A
strict s8 increase check therefore misses this descriptor. [Inventory of all 400 tables and
calls](unsigned_vectors.json) · [97 920 native checks](UNSIGNED_VECTORS_NATIVE.md)

```sh
uv run python tools/audit_797_candidate_vectors.py --all-unsigned
```
