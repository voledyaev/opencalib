# 797 early initialization of the selector and its input byte

English · [Русский](INITIALIZATION.ru.md)

Two addresses from the [matrix selection chain](REPORT.md) were checked in 40 stock 797 images. Selector F86D or F7DB lies within the initial internal RAM test range and equals zero after a successful test. Input byte F29F4 depends on application initialization mode. One branch clears it and the other retains its previous value.

| B120EQ16 segment | Selector F86D | Input F29F4 |
|---|---|---|
| Call at 002FA, stock RAM test and clearing F600–F9FF | 0 after the test | Out of range |
| Application initialization, FD00.3 = 1 | Outside the processing range | 0 |
| Application initialization, FD00.3 = 0 | Outside the processing range | Retained |
| Subsequent table of five ROM loads | Absent | Absent |

Addresses and byte values are hexadecimal. B120EQ16 passed the full SHA-256 check `ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b`. Checks for the other 39 images covered individual full SHAs, segment opcodes and operands, range tables and copy sources and destinations. JSON ranges include the start and exclude the end. See [all image data and native check fingerprints](initialization.json).

## Reset path

Vector 00000 jumps to 00200. After page setup at 00258–00267, the path through 002F2 passes start address F600 and final word address F9FE to function 00528. It writes and verifies two patterns before zeroing every word. Checks covered all 1024 bytes. Subsequent startup tests of F0000–F27FF and F4000–F7FDF leave a gap at F2800–F3FFF containing F29F4. Part of the path to 002F2 depends on reset state. The zero selector finding requires test completion.

The B120EQ16 application entry via 004F8 calls 1DBFC. At 952F2 the code clears FD00.3 and checks stock ROM flag B001C. All 40 images store zero there. In this configuration either of two subsequent calls returning 1 selects clearing. On B120EQ16 these are 95370 and 9451C. Their results depend on prior memory and startup checks. Setting FD00.3 enables an additional word test at F2800–F3FFF that covers F29F4 and ends by clearing the range.

At 1DDD6 the same bit selects a clearing table. B120EQ16 table BA960 specifies F0000–F7FDF and BA970 specifies F0000–F27FF and F4000–F7FDF. A zero pointer pair terminates each table. After the loops, procedure 95262 called at 1DE8E updates state in another range. Its indexed array base and index bound were checked separately. Interpreter 1DE92 uses table BC93E with five type 6 entries. On B120EQ16 it copies 1, 62, 1, 1 and 2 bytes into FB6C, FB6E, FBB0, F1272 and F127A respectively. Each other image's operands identify its destinations. Across all 40 SHAs none of these copies reaches F29F4 or the selector byte.

## Separate branch of range copying

Another early path copies a block into F0030–F57E1, including F29F4. Two encoded ROM bases place the corresponding source byte at 04A24 or 94A24. B120EQ16 stores F2 and 00 respectively. Other images also store F2 first, followed by 00, B9 or FC depending on the image. A word from the stock loop was checked at both calculated addresses. The branch transfers control to a separately loaded program. Its execution and return to the selector normalizer remain unexamined.

## Emulation and inference boundary

Eleven representatives cover all observed combinations of selector and procedure addresses, fill code, load code and copy records. Both FD00.3 branches ran on memory prefilled with 7D. Execution covered argument setup and stock loops for RAM testing, conditional clearing, state tracking and copying. Checks covered all F0000–F7FFF after clearing, internal F600–F9FF and adjacent guard bytes, all five ROM copy results and both target addresses. The 11 representatives yielded 22 modes, 110 table entry checks, 22 independent alternate branch word checks and 462 move/PSW controls. DPP, EXTP and EXTS addressing was modeled explicitly. Between segments the emulator resumes at a stock entry or return address. One NOP encoding (CC00) advances PC by two bytes. Neither the complete reset path nor ECU hardware was exercised.

After clearing, the next F29F4 read returns 0 unless another writer changes it. In the retention branch, a stock image alone cannot determine its initial value. The emulator's supplied mode, previous RAM and later values from tasks or peripherals remain outside verification.

```sh
uv run python tools/verify_797_selector_init.py
uv run python tools/verify_797_selector_init.py --headless "$GHIDRA_HOME/support/analyzeHeadless" --jobs 3 --out /tmp/797-init.json
cmp /tmp/797-init.json data/re/797_grid_selector/initialization.json
```

To repeat only B120EQ16, add `B120EQ16` and a separate output path to the native command.
