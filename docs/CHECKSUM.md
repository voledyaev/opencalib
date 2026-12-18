# M74 ROM checksum derived from firmware and verified

English · [Русский](CHECKSUM.ru.md) · [User guide](GUIDE.md) · [Project home](../README.md)

The ROM checksum algorithm for M74 and M74 CAN ECUs (Infineon XC2765X) was recovered from the firmware's machine code, run in an emulator and checked against 120 stock images and the official VAZ checksum table.

Reproduce the check from the repository root.

```sh
uv run python tools/verify_checksum.py images/stock_public images/stock_public/official_checksums.csv
```

See `images/stock_public/README.md` for the inventory and hashes. The images stay out of Git.

## ECU behavior

The following steps are confirmed in the code of `I444GI04`.

1. **Calculation.** Initialization calls `FUN_c0cb32`. It sums flash bytes in 16 KiB pages, from `0x300` through `0x322`, corresponding to file offsets `0x00000–0x8BFFF`. It uses a 32-bit accumulator (`add`/`addc`). The loop on page `0x303` stops at `0x2FFF`, so **sector `0x0F000–0x0FFFF` is excluded**. The watchdog is serviced between pages.
2. **Storage.** The low 16 bits go to RAM at `0xE01330` on `I444GI04`. The address varies by version.
3. **Verification.** Every second invocation, `0xC03F6A` compares that variable with a flash word. The instruction `cmp r12,[0xA28A]` uses DPP2 to access file offset `0x8A28A`. A mismatch signals a fault on monitor 49, P0601.
4. **Field format.** The 4-byte field contains the checksum word and its bytewise complement. It lies inside the covered region. A valid pair always contributes 510, so recalculation can normalize that contribution regardless of the previous contents.

**Measured.** Executing the machine code of `FUN_c0cb32` in the Ghidra emulator (`tools/ghidra/EmuChecksum.java`, 3,985,486 instructions) returned `0x0368D0BD`. Its low 16 bits, `0xD0BD`, match both the image field and the official checksum for `I444GI04`. Python produced the same 32-bit result.

`src/opencalib/checksum.py` derives pages and limits from each image's own code. It normalizes the field contribution to 510 and accounts for early M74 units reading the reserved sector as `9b1e`. A single range ending at `0x8FFFF` would give incorrect coverage.

## Input completeness

For M74/ST10 sums, `Params.validate()` checks each page range, its presence in the file and coverage of all four checksum bytes exactly once. This happens when deriving parameters and during `calc`, `stored`, `expected`, `verify` and `fix`, including calls with previously derived parameters. A Python slice truncated at end of file cannot count as a complete page.

An I444GI04 file cut just after the field at `0x8A28E` still contains the routine and field but lacks the remaining ranges through the exclusive end at `0x8C000`. Verification and saving both refuse it. The code in the specific image determines the boundaries independently of nominal file size.

<a id="предсерийный-i414da01"></a>

## Preproduction I414DA01

The separate `PrototypeParams` profile requires the full stock file's SHA-256. Nine loops starting at C49D44 sum unsigned bytes. Each initialization supplies a segment and an inclusive upper bound. The file ranges are 0x00000…0x0EFFF and 0x10000…0x8BFFF. The Ghidra checks covered 569,344 iterations, the result store at C16DC8 and both comparison branches at C4E6D2.

The complement sits at offset +8 from the compared word. The sum includes the original bytes of both words. Only the first word participates in the comparison. The adjacent RAM word at 0xBC2C does not participate.

The `check` command returns 1 on a mismatch. Both `info` and the editor explain that the discrepancy exists in the original file. Checksum repair and saving are disabled. A link to P0601 on the vehicle has not been established. This check supplies no internal software ID, edit set or monitor definitions.

```sh
uv run python tools/verify_checksum.py images/stock_public images/stock_public/official_checksums.csv
uv run pytest tests/test_m74_factory_grids.py -k prototype_checksum
```

## Verification on 120 images

For each production image, `tools/verify_checksum.py` derives the DPP layout, checksum routine with its pages and bounds, result variable, P0601 check and field address **from that image's own code**, then compares the results.

| Check | Result |
|---|---|
| Production checksum routine recognized | 119 of 120. The separate preproduction `I414DA01` routine compares RAM `0xBC2A` with ROM `0xC8BD58` (file offset `0x8BD58`). The stock reference is `0x862B` and the covered bytes sum to `0x2AF9` |
| Routine layout | 117 use pages `0x300–0x322` without sector `0x0F000`. Two include it, as discussed below |
| **Calculation matches the official VAZ checksum** | **107 of 109** images with table entries, using the file's zeros in sector `0x0F000` to reproduce the table calculation |
| Calculation matches the image field | 106 of 119 |

The two discrepancies with the VAZ table appear to be single-digit transcription errors. For `I444GS10`, the table says `B776` and the calculation and image field agree on `B766`. For `I484DK05`, the table says `92B3` and both other values are `D2B3`.

### Why the stored field can differ from the calculation

**Early releases include sector `0x0F000`.** The routines in `I414DB02` and `I444CB02` (2010) include the reserved sector, which the ECU reads as repeating `9b 1e`. Accounting for this gives the stored fields exactly, with `DD23 + C800 = A523` and `14C1 + C800 = DCC1` in 16-bit arithmetic. Emulating `I414DB02` with `9b1e` in sector 15 also reproduced the result. The official table used a zero-filled file. Later versions exclude the sector.

**P0601 disabled and field stale.** Eleven versions fall into this category, namely `I464AC03`, `I464GJ06_NFR`, `I464SG03`, `I464SG04`, `I464SN02_NFR`, `I465AH01`, `I465GH01`, `I465XX01`, `I474GG05`, `I484GW18` and `L464AF06`. The P0601 mask byte is 0 and the fault handler is skipped. The field retains the base version's checksum. For example, `I465AH01` contains `C695`, the official checksum of `I464GH04`. The official checksums for these releases agree with the calculation.

**Unexplained.** On `I465AI01` and `I484DH01` the monitor is enabled and the field differs from the calculation. Where an official checksum is available, it agrees with the calculation. The ECU's response remains unknown.

The verifier extracts the monitor index from the result store in the check itself and the mask address from the monitor dispatcher (`movb RL1,[r12+#mask]`). On all 119 images, P0601 has index 49 and the code tables contain `0x0601` at that index (`docs/re/monitors.md`). The mask can lie outside the DPP2 window. For example, `I464GJ06_NFR` stores it at `0x8135C`.

Four more versions disable P0601 but have a matching field, namely `I444GV13`, `I455AEK3`, `I455GDT4` and `I475MA02`. A zero mask disables fault confirmation, code storage and lamp handling. The checksum calculation still runs.

## Pitfalls

**Avoid fitted correction constants.** Several images have a stored checksum different from the simple sum. Adding a constant to a checksum byte could reproduce the original field while preserving the old discrepancy after an edit. Each case has its own cause. `I414DB02` and `I444CB02` include sector 15 as `9b1e`, a difference of `0xC8` modulo 256 in the high byte. `I464SG03` and `L464AF06` have P0601 disabled and retain the base field. `I484DH01` remains unexplained.

**Account for sector `0x0F000` when verifying an ECU dump.** Later releases exclude it, so its contents are irrelevant. Early releases include it and require the `9b1e` pattern read by the ECU.

**Derive the checksum address from the P0601 comparison instruction.** Depending on the version the field can be at `0x8A238`, `0x8A26C`, `0x8A286`, `0x8A28A`, `0x8A296`, `0x8A29A`, `0x8A2B2` or `0x8A2B8`.

## Separate 48-block profiles for the 797 family

`checksum_b120.py` uses 48 ranges, an unsigned sum of little-endian u16 words modulo 2^32 and a u32 complement. The table at B7800h lies in block 41. Before calculation, all pairs are normalized to 0/FFFFFFFF so a damaged complement cannot affect the block containing the table. After writing new pairs to a copy, the editor verifies all 48 blocks before transferring the result to the working image.

`word_profiles.py` lists **42 canonical primary IDs**. For each one, the checks cover size D0000h, the image's own ID, hashes of the complete helper, selector and caller, associated call-site fragments, startup DPP values, the exact 48 BOUNDS and exclusion of an alternate table. Verification and repair repeat the checks even with cached parameters. Size alone cannot select the algorithm. M74 images can also be D0000h. Word profiles additionally require a reset in segment zero. The “797+” label grants no compatibility and there is no fallback to M74 arithmetic.

The original B120EQ16 investigation covered **352 helper executions, 42 CPU checks and 156 research API checks**, including modified data and damaged sum/complement pairs. Each of the first four additional images had 100 native checks of its own. Subsequent native representatives cover all eight code groups. Each accepted profile matches its reference byte for byte across the helper and the full selector and caller. See `data/re/797_checksum_native/REPORT.md`, `data/re/797_groups/REPORT.md` and `data/re/797_groups/REPORT_all.md`.

All table entries matched on **34** stock files. On **8** files, 44/48 or 47/48 matched. Exact indices and stored and calculated values are in `data/re/797_groups/guardmanifest_all.json`. The mismatches coexist with independently measured arithmetic. B174DR03/B126ES01 passed **200 original helper, 32 selector and 96 repaired-block native cases**. Independent normalization and repair on RAM copies of all 42 files gave 48/48. No original BIN was overwritten. The input checksum status remains visible and grants no extra confidence in field definitions or edit sets.

The caller has a conditional bypass when logical0341=55. Runtime DPP values and whether this check is mandatory in the vehicle remain unknown. A factory mismatch or a successful host repair cannot establish image damage, ECU failure or correct hardware operation.

Four original catalog entries lack standalone profiles. 22XC052S duplicates the BIN with primary ID B122HR01. 33XCO305 is an unconfirmed alias of B120ER17. B1C02Q05 has a different external layout and missing physical ROM bytes. B174DR04 is a container whose payload mapping is unknown. An alias BIN may be recognized by its canonical ID, but the alias gets no separate guard. An unregistered profile or changed guards must produce `UnsupportedECU`. For B103EQ09, 32 external blocks were verified separately, but two internal ranges are missing (`data/re/b103_checksum/REPORT.md`). Partial verification grants no general B103 save permission.

## M73 Bosch application CRC32 verification only

`checksum_m73_crc.py` and `ReadOnlyCRCParams` support verification for **30 measured files or variants with 26 IDs**. There is no writer or repair API and standard saving is disabled. Each file must pass its own ID, code, table, prefix and tail checks. Format and family name alone are insufficient.

The normal CRC32 uses polynomial `04C11DB7`, seed `FFFFFFFF` and addresses 0 through field+3, substituting zeros for `8000..17FFF`. The field is the big-endian complement of the preceding CRC. The full residue is `C704DD7B`. All 30 stock fields matched an independent calculation. The native updater, source masking and initialization were checked on a representative image (`data/re/m73_bosch_checksum/REPORT.md`).

`expected`, `stored` and `verify` are available. `fix()` refuses and standard `save()` creates no file. A valid application CRC does not identify which edits would be meaningful. No separate mandatory persistent boot checksum field for these edits has been established. Other checks may still exist. Neither a safe edit region nor full boot validation is claimed (`data/re/m73_bosch_boot/REPORT.md`). The editor cannot enable saving for this family through a word or M74 algorithm.
