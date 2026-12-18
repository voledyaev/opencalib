# M74K · Fuel cut and fan request hysteresis

English · [Русский](m74k_params.ru.md)

Tests ran on 2026-10-21 with `I428RF09` and `I429RF02` using Ghidra 12.1.4, `C166:LE:16:default` and flash base 0. The instruction bytes in all saved listings matched the input images. See `data/re/m74k_params/` for listings and SHA-256 hashes and `gates.json` for the summary. ECU behavior and physical scales have no independent verification here.

## The result

| File field | Stock value | What is established by the code of both images |
|---|---:|---|
| `0x774CA` u16 LE | 6188 | Set `FD6E.1` if RAM `F4062` is strictly larger than the field |
| `0x774CC` u16 LE | 6178 | Clear **the same flag** if RAM `F4062` is strictly smaller than the field |
| `0x77073` u8 | 141 | Set `FDA6.11` if RAM `F402A` is at least the field value |
| `0x77072` u8 | 138 | Clear **the same flag** if RAM `F402A` is no larger than the field |

Addresses coincided with existing `Ind_FuelOff` and `Ind_Vent`. It is a confirmation of the structure and roles of thresholds, but not an independent proof of units. The definition formulas show 6188/6178 rpm and 101/98 °C; The scale derivation from the crankshaft period measurement and the ADC temperature conversion has not yet been performed. Confidence levels in the database have not increased.

**Both M74K cutoff fields govern hysteresis of a single flag.** At 6178, at 6188 and throughout the interval the flag retains its state. I444GI04 has a hard cutoff and a separate soft limiter. The “rev limiter” label for the second field and guidance for raising two independent limits do not apply to the two M74K versions. The CLI and GUI label and explanation changes cover only these identifiers.

## From cutoff comparison to output handlers

Both images contain the following instructions at `0x01D5EA–0x01D611`.

```text
extp #0x3D,#1 ; mov r12,[0x0062]   RAM F4062
extp #0x1D,#1 ; cmp r12,[0x34CA]   file 774CA
jmpr ULE,skip_set ; bset FD6E.1
extp #0x3D,#1 ; mov r12,[0x0062]
extp #0x1D,#1 ; cmp r12,[0x34CC]   file 774CC
jmpr NC,skip_clear ; bclr FD6E.1
```

The four `jb FD6E.1` instructions at `0x018516`, `0x018560`, `0x018596` and `0x0185E0` branch around the addition of duration `F4060` to timers `FE90/FE92/FE94/FE96`. The listing confirms this behavior. Suppression of injector pulses is consistent with the definition and four channels, though the physical pin assignments lack independent confirmation.

## Fan: hysteresis and additional delay

The beginning of the temperature pair: `0x03F53E` for I428RF09, `0x03F4EA` for I429RF02. On at `T >= ON`, off at `T <= OFF`; The `FDA6.11` flag is retained inside the window. Then it is combined with `FDA6.10` and `FD12.0`, and with `FD1C.7` set, another control branch is used. Therefore, the temperature pair does not describe all the conditions that enable the output.

**Read-only research candidate.** Byte `0x7706F = 30` is a candidate delay. At `0x03F58E`/`0x03F53A`, the code loads it, compares it to an `A2C0` counter, increments the counter (`SUB …, ONES`, where ONES=FFFF), and forms `FDA6.9`. This bit affects the final `FD02.8` request. In the absence of a request, the counter is reset via `ZEROS` (`FF1C`). The code confirms a timing condition. Its duration in seconds, the call period and the physical output are **unknown**. The field is not added to the user editor.

## Reproduction

Search for addresses without reading the definition database:

```sh
python3 -I tools/derive_m74k_params.py images/stock_public_c166
```

Of 47 local images, the narrow signature found both pairs in each of the two M74K images. The other 45 had no match. They may still implement the same functions with different code patterns. JSON records hashes, machine bytes, threshold roles and potential branches testing the same bit. Branch candidates come from byte matches and require disassembly.

After importing with a zero base (instruction in `docs/REVERSE.md`), obtain a listing using `ListAt.java`:

```sh
"$GH/support/analyzeHeadless" ghidra_work/C166FAM c166fam \
  -process I428RF09.bin -readOnly -noanalysis -scriptPath tools/ghidra \
  -postScript ListAt.java 0x1d5ea 12 0x3f518 59 \
    0x18512 13 0x1855c 13 0x18592 13 0x185dc 13
```

For I429RF02, replace the image name and `0x3f518` with `0x3f4c4`.

## Match check I455GCT3

The 786432-byte control copy is the same as `images/stock_public/I455GCT3.bin` by SHA-256 `6998a3dab36e9d959eb5d1f17f2ef287ee0ebae5d3b4bb51b29778e97efed82e`. Repeated matching of the same file does not increase the number of verified images.
