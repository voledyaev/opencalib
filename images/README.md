# Firmware reference images

[Русский](README.ru.md)

Git excludes third-party `.bin` files. The inventories and checksums let
you verify that local copies match the images used by tests and research.
Tests look in this directory by default. Set `OPENCALIB_IMAGES` to point
them elsewhere. Tests that require missing images are skipped.

Check the [reference hashes](SHA256SUMS) from the repository root.

```sh
(cd images && shasum -a 256 -c SHA256SUMS)
```

Separate inventories cover [M74 and M74 CAN](stock_public/README.md),
[M73 and M74K](stock_public_c166/README.md) and [797](stock_public_797/inventory.csv).

## I444GI04 references (Granta 1.6 8V, ECU 11183-1411020-62)

| File | SHA-256 | Description |
|---|---|---|
| `I444GI04_stock.bin` | `166bbdd4…bff59b` | **Factory baseline** for comparisons and edits. |
| `I444GI04_EVRO2_track.bin` | `2cc77bc4…a15e572` | **Track build.** Stock plus the `dk2` edit set (30 addresses), a VIN at `0x70000` invisible to the scanner and a recalculated checksum. It completed one competition season without reported faults. Later work on ignition timing, fueling and idle used this build. |
| `I444GI04_EVRO2_min.bin` | `4eec2d78…7c483` | Fallback with only 8 independently confirmed downstream oxygen sensor addresses and a VIN. Never installed in a vehicle. |
| `I444GI04_donor_tune.bin` | `fc9531f8…e3e88a9` | **Third-party tune** captured before project edits. The EEPROM identification area was blank and `0x70000` held the factory placeholder. Comparison only. Observed differences include ignition advance of +2…+5 across the map, idle 840→850 and cutoff thresholds 6000/6500→6600/6800. |
| `I444GI04_civil.bin` | `447cad94…f150a383` | **Draft for road use.** Code and calibrations match `I444GI04_stock.bin` byte for byte. EEPROM came from `dumps/m74_cdf66913.bin` (2026-07). The build used vehicle documentation for the VIN, body serial (`$1A 98`), engine number (`$1A A2`) and document date (`$1A A3`). `A1` is unset, counters contain `0xFF` and the write lock is 1. The draft requires a fresh EEPROM capture before use. |

The command below uses placeholders for the private values supplied when
building the draft. The roles assigned to `$1A 98` and `$1A A2` are hypotheses.
Keep vehicle identifiers and firmware files private.

```text
opencalib passport images/I444GI04_stock.bin --eep-from images/dumps/m74_cdf66913.bin --vin <VIN> --clear-eol --body <body> --engine <engine> --date <DD-MM-YYYY> --default-counters
```

**VIN.** The factory placeholder at `0x70000` is identical across 90 factory
images. The scanner reads the VIN from the emulated EEPROM identification
records. See [I444GI04, section 7a](../docs/I444GI04.md). The 832 KiB stock
image contains the source vehicle's identification fields and counters.
Writing that complete image also transferred these fields to the target ECU.

## Captures in `dumps/`

Files are deduplicated and named by SHA-256. Original names can be misleading.
For example, one file named `I444GI04.bin` contained a modified build.

Compare the regions separately. Code and calibrations (`cal`) occupy
`0x00000–0xBFFFF`. The ECU updates adaptations, counters and identification
data in `0xC0000–0xCFFFF` (`eep`). Matching `cal` and different `eep`
indicate the same code and calibrations with differences in the writable area.

| File | cal | eep | Bytes different from stock, cal / eep | Description |
|---|---|---|---|---|
| `m74_166bbdd4.bin` | `5e5db13ad7` | `15d024b1a0` | 0 / 0 | Factory baseline |
| `m74_e8d7579a.bin` | `125be17e63` | `15d024b1a0` | 8 / 0 | Intermediate Euro 2 build with 8 addresses and no VIN edit |
| `m74_0bc878b6.bin` | `250845f750` | `15d024b1a0` | 12 / 0 | Intermediate Euro 2 build |
| `m74_36c77974.bin` | `4bcc5a5946` | `15d024b1a0` | 22 / 0 | First Euro 2 build written to the ECU (8 addresses plus VIN). **Checksum left unchanged.** P0601 appeared after about 3 minutes. |
| `m74_4eec2d78.bin` | `50e314d1d3` | `15d024b1a0` | 26 / 0 | Same as `I444GI04_EVRO2_min.bin` |
| `m74_2cc77bc4.bin` | `6f61a4adb5` | `15d024b1a0` | 48 / 0 | Same as the track build `I444GI04_EVRO2_track.bin` |
| `m74_fc9531f8.bin` | `db8b440e46` | `4892e9393b` | 5943 / 21786 | Same as `I444GI04_donor_tune.bin` |
| `m74_7b38e954.bin` | `db8b440e46` | `888dd336ef` | 5943 / 21795 | Same third-party tune with different adaptations. Found in 18 bench backup copies. |
| `m74_e4fa68fc.bin` | `db8b440e46` | `6d15a797fb` | 5943 / 23503 | Same third-party tune in a third adaptation state |
| `m74_8690df63.bin` | `586d2b02ec` | `15d024b1a0` | 4118 / 0 | Readback of `m74_36c77974`. Only reserved sector `0x0F000` differs, reading as `9b1e…`. |
| `m74_cdf66913.bin` | `586d2b02ec` | `4da0c23c6f` | 4118 / 3199 | Same build after engine operation and adaptation learning |
| `m74_8337e3e0.bin` | `1e0335d651` | `15d024b1a0` | 8017 / 0 | Same build with **code sector `0x1B000` cleared** except the first page. Bytes `0x1B000–0x1B07F` remain intact, followed by zeros. Bench backup after an interrupted write on 2026-07-31. |
| `m74_7fefd19e.bin` | `1e0335d651` | `4da0c23c6f` | 8017 / 3199 | Same damaged sector with learned adaptations. The ECU ran in this state. |
| `m74_5dbc585a.bin` | `f927d4b202` | `ab4d6a6529` | 779275 / 63517 | **Failed capture** with entropy 7.98 bits per byte and no firmware markers. Bench backup from 2026-07-30. |

The `cal` and `eep` columns give the first 10 hexadecimal digits of each
region's SHA-256 digest.

## Reserved sector `0x0F000` in I444GI04 captures

K-line captures contain the repeating pattern `9b 1e` in `0x0F000–0x0FFFF`.
The factory file contains zeros there. The I444GI04 ROM checksum routine
skips this sector. Check the original bytes directly. Early M74 versions
use different ranges, as explained in the [checksum notes](../docs/CHECKSUM.md).

Each of the 14 files was checked as captured and in two in-memory copies
with this sector filled with zeros or repeated `9b 1e`. All 13 recognized
images retained the same result. No checksum profile matched `5dbc585a`.

| Matching checksum | Checksum mismatch |
|---|---|
| `166bbdd4`, `0bc878b6`, `4eec2d78`, `2cc77bc4` — stock and recalculated builds | `e8d7579a`, `36c77974` — early builds without recalculation |
| `fc9531f8`, `7b38e954`, `e4fa68fc` — three captures of the same third-party tune | `8690df63`, `cdf66913` — readbacks of `36c77974` retaining its original checksum mismatch |
| | `8337e3e0`, `7fefd19e` — the same build with damage in sector `0x1B000` |

The failed capture (`5dbc585a`) and the damaged image (`8337e3e0`) both
appeared among ordinary backups. The first lacks a software ID. For the
second, comparison with the file written to the ECU locates the damage.
The original file already had a checksum mismatch.
