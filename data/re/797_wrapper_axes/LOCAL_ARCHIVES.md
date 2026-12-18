# Local images and archived B13KSS02-ver.2

English · [Русский](LOCAL_ARCHIVES.ru.md)

The 213 local RAR archives in opencalib contain 219 BIN files with 214 distinct SHA-256 hashes.
All 213 previously recorded hashes are present. The sole addition is `B13KSS02-ver.2.bin` from
`b13kss02.rar`, SHA-256 `9d877dec2244264d0899bf6df12f5686a6421e63c22a81f3760d5e45db52cba5`.
Neither the archived variant name nor matching code with canonical B13KSS02 establishes factory
origin.

In the variant, actual call `0x3D516` leads to near wrapper `0x2303A` with descriptor
`0xBC328`. The dimensions are 5×4, s8 row points −128, −51, 0, 51, 127 and u8 column points 20,
35, 65, 125. Execution on this SHA covered 20 factory nodes, 20 nodes with distinct markers in
emulator memory and two intermediate checks. Between rows −51 and 0, input −25 in the first
column returned 96 on factory cells and 110 on markers. Far wrapper `0x23254` passed 42
comparisons when explicitly supplied the same arguments. No direct branch to its entry was
found in the studied region. This emulator call cannot establish firmware use of the far entry.

The archived variant differs from the canonical file in exactly 40 bytes, with 4 in the 64 KiB
block starting at `0x20000`, 30 in the block at `0xB0000` and 6 at `0xC0000`. All 31
descriptor, axis and cell bytes of the map under study match the canonical file.

## Coverage

Checks covered regular BIN/ROM/ORI/HEX/S19/MOT files and RAR, ZIP, WHL and TAR.GZ archives in
the editor and loader trees, excluding Git internals, virtual environments and interpreter and
test caches. Each BIN in RAR archives was read by index with length and CRC32 checks. The
search also found 113 EEP files, 176 text files, 33 JPEGs and one extensionless 1024-byte file,
all excluded from BIN counts. The two projects' distributions contain only three distinct BINs
of short loader stages matching the loader source tree.

The 406 regular full-size BINs yielded 227 SHAs including 14 beyond the original corpus. Of the
additional files, 13 matched the boot region and both software ID strings of I444GI04. One
remained unidentified. None of the new regular files contained verified near/far wrapper
bodies, their exact axis and table routines or the target sequence of signed comparisons. Other
implementations or containers of unknown format remain possible. The local full-size BIN
inventory totals 228 SHAs including the archived variant. The report omits private dump names,
identification details and file contents. [Inventory and execution
results](local_archives.json)

```sh
uv run python tools/audit_797_local_archives.py --loader-dir PATH/TO/LOADER --headless PATH/TO/analyzeHeadless
```

Extraction requires `lsar` and `unar`. A normal run compares results with the inventory.
