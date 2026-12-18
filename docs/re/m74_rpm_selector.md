# M74 · Selecting a second pair of engine speed thresholds

English · [Русский](m74_rpm_selector.ru.md)

In 29 of 120 stock files the program selects injection cutoff and engine speed governor thresholds from two pairs. Selection of the second pair requires both a set `FD76.4` at the time of the check and a nonzero calibration byte. Both thresholds use the same saved decision. All other combinations load the primary pair.

| Stock byte | Files | What the file establishes |
|---|---:|---|
| 0 | 16 | This fragment always selects the primary pair |
| 1 | 13 | A clear flag selects the primary pair and a set flag selects the additional pair |

The byte is at file address `0x81322` in 28 files and `0x81324` in `I465XX01` (value 0). A value of one occurs in seven `I474*` and six `I475M*` files. The physical meaning of the flag and its state at a particular instant of engine operation remain unknown.

## How the code reads the thresholds

In `I474DD05` at CPU address `C36304` instruction `JNB FD76.4` branches to a clear of the intermediate bit. With the flag set, `MOVB RL6,0x5322` reads the calibration byte and `JMPR cc_EQ` branches to the same clear if the byte is zero. A nonzero byte executes `BSET FF10.6`. At `C36314` instruction `BMOV R8.15,FF10.6` saves the result and sets the N flag from the source bit.

- When N=1 the next load takes the governor setpoint from `0x8236E`. When N=0 the `JMPR cc_NN` branch selects `0x804CC`.
- At `C363CA` instruction `JNB R8.15` selects cutoff threshold `0x82370` for 1 and `0x804CA` for 0. Between these decisions the code changes bits 13 and 14 of R8 while preserving bit 15. Intervening instructions and relative branches were checked in all 29 files.
- In `I465XX01` all four data addresses shift by two bytes. The script resolves operands using each image's DPP values and checks them against thresholds independently derived from their consumers.

## Source of the flag

All 29 images contain two sequences with direct `BSET FD76.4` instructions. Both compare a RAM byte with 9 and 10. Equality with 9 sets the flag and equality with 10 clears it. These local write branches do not imply that other input values clear the flag. Separate clear paths also exist. For example, `I474DD05` has another direct clear at `C497E4`.

In `I474DD05` the first sequence reads `E020D5` and sets the flag at `C49806`. The second reads `E014DE` and sets it at `C5F5A0`. RAM addresses vary and the script prints them for each version. Finding two writers leaves their call order, the active application branch, the source of each byte and their physical meaning unknown. Threshold selection alone also cannot establish actual activation speeds for all engine limiters.

## Reproduction

Run `python3 tools/audit_m74_rpm_selector.py` from the project root. Optionally pass the directory containing the stock `inventory.csv` as the first argument. The check verifies 120 full SHA-256 digests and prints four instruction addresses per dual-pair profile (two loads and two flag sets). It checks both branches, preservation of the decision between them, both address tables and the stock byte value. Three negative controls change the polarity of the first jump, the bit in the second jump and the constant in a flag writer in memory. Each modified variant must be rejected.

The example listing was independently checked using Ghidra 12.1.4 and processor `C166:LE:16:default`. After importing `I474DD05.bin` at base `0xC00000`, reproduce it with `tools/ghidra/ListAt.java` and arguments `0xc36304 16 0xc363ca 5 0xc497e8 14`.
