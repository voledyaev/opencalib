# Final review of 53 legacy checked records

English · [Русский](REPORT.ru.md)

`baseline.json` freezes the 53 legacy checked records and their original
`legacy_verified` values extracted from the first audit before its output
was replaced. Membership is independent of current flags and excludes
new partial records. The script requires 53 distinct baseline IDs and
shows `legacy_verified`, `current_verified` and `current_trust` side by side.

The standard `verify_markup.py --merge` path updated only `verified` for
I464SG03/I484DH01. Of the original records, 51 retain checked status.
The two exceptions had measured checksum mismatches, and I464SG03 also
had ambiguous identity. Missing scalar stock contracts did not cause the
change. The 40 new partial records form a separate cohort. The audit
itself changes no source definitions, database entries or flags.

## Results

- All 53 exact software names were found once each in the allowed
  directories. All 53 SHA256 digests match the inventory or SHA256SUMS.
- Across 212 available function sets, **9262/9262 expected bytes matched**.
  The original six verification pairs gave **13342/13342 matching values**
  without mismatches or out-of-bounds accesses among the values checked.
  These counts differ because the original pairs include throttle words
  and ADC values.
- Checksums derived from the image code yielded 51 `ok` and 2 `mismatch`.
  JSON includes each procedure's geometry and checksum field.
- `expected_software` yielded 52 `matched` and one ambiguous ID.
- 50/53 have `markup_full=true`. One fails identity and two lack full
  throttle/ADC contracts. Legacy `checked` does not express these newer
  criteria precisely.

## Conflicts with the old checksum=ok status

| Software | SHA256 | Field 0x8A28A | Current calculation |
| --- | --- | --- | --- |
| I464SG03 | 33afe9cacdb0865e620575193ae3cd746085237e5f06189c7cdfd8959b9b0a49 | 89 64 76 9B | CE F5 31 0A |
| I484DH01 | e0b37075fd2afe6274eae74ff92c57a5c4f086b6973f36296ab0f9dd14587db1 | 42 98 BD 67 | F0 D7 0F 28 |

Both old `verified` entries recorded `checksum=ok` without a SHA. Their
`CRC_offset` entries contained unsigned constants `[4294967227,4294967151]`
(-69,-145) and `[4294967122,4294967249]` (-174,-47) respectively.
These fields do not identify the historical code that produced `ok`.
This audit does not reproduce an unknown legacy algorithm with corrections.
Both files match their inventories, so the discrepancy alone cannot
establish file damage.

Both profiles cover pages 0x300..0x322, with limit 0x2FFF on 0x303 and
0x3FFF elsewhere. `checksum.find_params` extracted parameters from the
images and Python computed the sums. This check involved no new CPU
execution. See the stored-field discrepancies in `docs/CHECKSUM.md` for
earlier native results. P0601 is disabled in I464SG03. Behavior on
I484DH01 with the monitor enabled remains unknown.

I464SG03 contains two IDs known to the database, `I464SG03` and `L646AF06`.
The updated `verify_markup(expected_software=...)` contract reports
`ambiguous_known_ids` despite matching all available calibration stock
bytes. A second known ASCII ID alone cannot establish another firmware
version or resolve identity under this criterion.

## Coverage gaps

On I428RF09 and I429RF02, `Index_DZ`/`Index_ADC_DZ` have sentinel
0xFFFFFFFF and stock values `[0]`. The verifier reports `incomplete_pairs`
and `invalid_float64`. These fields are raw throttle/ADC definitions
with unknown trust. The four function sets checked for each image matched
their expected stock bytes. Incomplete raw coverage alone reveals no
error in an available recipe.

All 53 entries contain Ind_FuelOff/Ind_Vent. These 106 parameters lack
expected factory values in the `verify_markup` contract and retain legacy
trust. Missing coverage cannot establish an incorrect address, scale
or purpose. Recipe byte agreement establishes neither physical effect,
complete deactivation nor scalar meaning.

## Resolution and limits

1. Corrected `current_verified` entries for I464SG03/I484DH01 keep the
   observed `checksum=mismatch`. The baseline retains the old `checksum=ok`
   as reproducible evidence of the discrepancy. Factory bytes and
   CRC_offset were left unchanged.
2. Identity remains ambiguous for I464SG03. Resolving it requires
   independent criteria beyond matched recipe addresses or selecting
   the first known ASCII ID.
3. The remaining 51 legacy checked entries retain their status. The 106
   scalar parameters have coverage gaps rather than observed mismatches.
4. Matching all available function stock bytes gave no reason to change
   their addresses or values. Earlier limits on the interpretation of
   those sets still apply.

## Reproduction

```sh
uv run python tools/audit_legacy_trust.py
```

The script writes `data/re/legacy_trust/audit.json`. It uses
`verify_one(..., expected_software=SW, known_ids=...)` and checks every
stock byte of functions exposed by the editor. JSON excludes ASCII
identity records, VIN and source URLs. The audit leaves the input images,
source definitions, database, tests and shared tools unchanged.
Rerunning it preserves the original baseline.
