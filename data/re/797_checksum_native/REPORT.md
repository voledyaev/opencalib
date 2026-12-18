# B120EQ16 offline checksum verification

English · [Русский](REPORT.ru.md)

All 48 checksum entries on this B120EQ16 were successfully recalculated offline. Native helper `958F0–95948` ran in Ghidra and matched an independent arithmetic model on the stock image, carry tests and modified copies. Repairing sums together with their complements restores all 48 checks, including block 41 containing the table itself.

This original verification establishes the B120EQ16 byte algorithm in the C166 model only. Hardware remains untested. The editor enables this scheme for **42 canonical primary IDs** through `checksum_b120.py` and `word_profiles.py` with profile-specific code/ID/BOUNDS guards. Of these, 34 stock tables matched the calculation and eight have a separate stored-mismatch status. These mismatches do not contradict the native arithmetic. See [extended verification](../797_groups/REPORT_all.md) and [exact fields](../797_groups/guardmanifest_all.json). The research runner leaves original images unchanged.

## Reproduction and artifacts

```sh
.venv/bin/python tools/verify_797_checksum_native.py
```

The local stock file `images/stock_public_797/B120EQ16.bin` must have size `D0000` and SHA-256 `ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b`. The runner checks the file before execution, imports it read-only into Ghidra using `C166:LE:16:default`, runs `ProbeMoveFlags.java` and `Probe797Checksum.java` and saves the listing and 48 calculations as JSON. The runner specifies the Ghidra path. Modified images exist only in memory. No flash files are written.

- `tools/ghidra/Probe797Checksum.java` handles native execution and state guards.
- `tools/verify_797_checksum_native.py` runs independent Python checks, candidate regressions and Ghidra, and generates JSON.
- `tools/797checksum_candidate.py` is a pure Python API candidate for review.
  It is not registered in the editor and does not perform file operations.
- `checksum_listing.json` contains the full run results.

## Algorithm and boundaries

The helper reads accumulator `87BC/87BE`, current 32-bit linear address `87C2/87C4` and four-byte group counter `87CA`. It temporarily sets DPP0 to the source word page. Each iteration performs two `ADD` instructions on the low word and two `ADDC` instructions propagating carry to the high word. The result is the unsigned sum of little-endian 16-bit words modulo `2^32`. DPP0 is restored.

`9594A–95A36` selects page `2D` and offset `3800`, i.e. file address `B7800`. The first u32 at alternative address `1E0` on stock is `01E000FA`, failing the requirement for zero. An index >=2 or cleared `FF12.10` selects the main address immediately. The original run executed the sum helper dynamically. The [group checks](../797_groups/REPORT.md) also executed the selector. The complete runtime calling context remains unknown.

Table `B7800..B7AFF` contains 48 records of 16 bytes each.

```text
+0  u32 LE start
+4  u32 LE inclusive end
+8  u32 LE sum of words
+12 u32 LE bitwise complement of the sum
```

The caller clears the accumulator and passes `(end + 1 - start) >> 2` groups. All 48 actual ranges are aligned and each stays within one 16-KB page and within the file. JSON and the fixed candidate profile contain all boundaries. The following ranges are excluded.

- `8000..17FFF`;
- `1FE00..1FFFF`;
- `B7F04..B7FFF`.

Entry 3 covers `1C000..1FDFF` and entry 41 covers `B4000..B7F03`. All other entries cover full pages. A zero counter with low address word 0000 increments the high half of the returned pointer. This helper behavior was reproduced separately. Production profiles do not allow empty blocks.

## Checks

The full run included **352 native + 42 CPU + 156 candidate checks**. Another 196 listing lines matched the image byte for byte.

| Native cases | Count | Coverage |
|---|---:|---|
| Stock | 96 | All 48 blocks, initial DPP0 `0/3FF`, initial sum 0 |
| Synthetic | 108 | `0/1/2/3/16/4096` groups, `00/FF/pattern` data, `0/FFFF/FFFFFFF0` accumulator, DPP0 `2E/3D` |
| Boundaries | 4 | Last 4/8/12 bytes of the page, zero counter with low16=0 |
| Altered | 48 | One mutation of the last byte of each block |
| Corrected | 48 | All 48 mutations together, all pairs repaired |
| Normalized | 48 | All pairs deliberately corrupted, then normalized and repaired |

Each native run checks all RAM at `F0000..F7FFF`, the sum, returned pointer, all four DPP registers, preservation of GPRs `r0/r6/r7/r8/r9/r13/r14/r15` and ROM outside `FE00..FFFF`. The ROM guard excludes that window because it holds the model's SFR/CPU context and PSW changes there. It lies outside all checksum ranges. Data and logical RAM operands are injected. External runtime context remains unproven. The final RETS is skipped and the call stack is omitted.

Candidate tests use independent expected deltas `+256/-256` for each of 48 mutations and check exact output bytes and unchanged input. They also cover simultaneous mutations, corrupted complements and 56 rejection cases involving unknown sizes, IDs, code, boundaries or the alternate table.

## Repairing a table that covers itself

The table lies in block 41. Each canonical `sum/~sum` pair contributes `1FFFE` to the sum of 16-bit words regardless of the sum value. With intact complements, replacing a pair with another consistent pair leaves the block 41 sum unchanged.

With a damaged complement, calculating block 41 before replacing pairs would yield an incorrect sum. The candidate first sets **all 48 pairs** to `0/FFFFFFFF` in a separate copy, calculates every sum, writes sums and complements, then rechecks all 48 entries. All 48 blocks passed native execution and produced bytes identical to repair of the canonical table.

## Profile in the editor

`src/opencalib/checksum_b120.py` implements `params(data) / verify(data) / repair(data)` for **42 explicitly registered canonical profiles**. The `repair` function returns a new `bytes` object. Only the 384 bytes in sum/complement fields may change. The code checks all descriptors and anchors before modifying the copy. Consistent inputs return unchanged. Stored mismatches have a separate input status and do not prevent algorithm recognition.

The product uses a dedicated `BlockParams` for multiple 32-bit word sums. M74 Params supports one 16-bit field only. Acceptance requires matching size, primary ID, profile-specific SHA-256 anchors for the complete helper/selector/caller, associated callsite fragments, startup DPP, all 48 exact boundaries and a condition excluding alternate table selection. Images outside the explicit verified list are rejected. The profile is rechecked even with cached `BlockParams`. Changed anchors or boundaries cannot be repaired as ordinary checksum mismatches.

Repair normalizes a copy and verifies all 48 records again before changing the live image. Recalculation remains mandatory with no M74 fallback. `tests/test_b120_checksum.py` checks independent deltas for every block, normalization of corrupted pairs, rejection after profile changes before modifying data, logging or creating a file, and apply/save/reopen for four sets. This verifies bytes only. Hardware effects remain unknown. Initial B120EQ16 verification rated four sets `checked`, scalars `unverified` and overall status `partial`. Expanding the checksum registry does not automatically raise these ratings.

Host repair was tested separately on RAM copies of eight canonical stock inputs with 44/48 or 47/48 stored matches. B174DR03/B126ES01 yielded 200 original helper, 32 selector and 96 repaired-block native cases. All 48 repaired fields of each representative matched independent calculations. No stock BIN was written. These results do not establish damage to the original image. Logical address `0341=55` permits skipping the check. Actual runtime DPP/flags and whether the ECU requires verification remain unknown. See [group results](../797_groups/REPORT_all.md).

22XC052S/33XCO305 are not separate canonical profiles replacing B122HR01/B120ER17. B1C02Q05 has a different incomplete external layout. B174DR04 is a container with an unknown payload map. A family label alone cannot qualify these files for the word registry. Unknown or altered profiles still require `UnsupportedECU` without M74 fallback.

Untested areas include physical flash mapping, the full ECU check, error handling at `956F0`, loading/running the repaired image, the device and bench operation. Separate B103EQ09 external-image evidence excludes missing internal ROM bytes and does not authorize general saving. M73 Bosch uses a different application CRC32. The product only verifies 30 measured files/versions and offers no repair/save for that scheme. CRC verification establishes neither valid edit addresses nor complete boot validation.
