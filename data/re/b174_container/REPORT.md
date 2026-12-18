# B174DR04 container audit

English · [Русский](REPORT.ru.md)

The mapping from this container to ROM addresses **remains unknown**.
No decoded image was available for checking native vectors, software
identity or the 48 checksums. This file cannot support adding a B174DR04
profile.

## Measurements

Input `images/stock_public_797/B174DR04.bin` contains 267854 bytes.
Its SHA256 digest is
`54ba5db68e4e7aad9013adb62e04d38cbdc41f0c11bb3499c65eacaa798095e2`.
The first 16 bytes read `SMS-SoftBschM797` in ASCII.

| Offset | u32 LE | Interpretation |
| --- | --- | --- |
| 0x10 | 0xAA06636F | Unknown |
| 0x14 | 0x000D0000 (851968) | Plausible ROM size, field layout unconfirmed |
| 0x18 | 0x0DC34B32 | Unknown |
| 0x1C | 0xC06E030B | Unknown |
| 0x20 | 0x00003AD4 (15060) | Unknown |

Entropy after 0x24 is 7.999354 bits per byte. Several representations
could produce this result. It establishes neither encryption nor compression.

`audit.json` records all 270 bounded attempts.

- 260 zlib candidates met CM=8, CINFO<=7 and FCHECK modulo 31. None
  decoded as a complete stream.
- Raw DEFLATE failed at the tested offsets 0, 16, 20, 24, 28, 32, 36, 40,
  48 and 64. This leaves other starting offsets, codecs and preprocessing open.
- No gzip, bzip2, xz or ZIP signatures occurred. The audit did not attempt
  signatureless formats at every offset.
- Each attempt had a 2 MiB output limit. No payload files were written.

All four positive controls passed. The script recognized and fully decoded
zlib/gzip/bzip2/xz data compressed by the Python standard library, recovering
the expected length each time. These controls exercise the tool alone.

## Public documentation and limits

A limited search covered the exact magic and vendor documentation.
The official CombiLoader documentation distinguishes ordinary BIN,
compressed SMS-BIN and the newer SMS-Soft Container File. One page calls
SMS-BIN a closed format. The material found gives no byte layout for this
header, codec, payload transformation or integrity check. The exact
relationship of this magic version to the documented variant remains
unconfirmed. No usable public specification or decoder surfaced within
the search scope. One may still exist.

Further work requires a lawfully obtained plain BIN with independent
verification or documentation for this specific container version.
Stripping the header, assuming 0x14 is a length, treating a random 789C
as a stream or using a container CRC as proof of ROM contents would be
unjustified. The audit used no keys or license bypass and changed neither
the source file nor the registry.

## Reproduction

```sh
uv run python tools/audit_b174_container.py images/stock_public_797/B174DR04.bin --output data/re/b174_container/audit.json
```

The script reads the input and writes only JSON metadata and attempt
results. It provides no SMS-BIN decoder or evidence of hardware behavior.
