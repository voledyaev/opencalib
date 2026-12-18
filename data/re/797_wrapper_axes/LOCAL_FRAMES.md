# User stack on two paths to the index read

English · [Русский](LOCAL_FRAMES.ru.md)

In 42 checked ROMs, after loading four DPPs at 0x258…0x267, the instruction at 0x268 sets R0 =
0xE7FE. The same value is loaded at 0x318, 0x342 and 0x37A. It lies in window 0xE000…0xE7FF,
which maps to identical physical addresses under startup DPP3. On each SHA the two working
counters reside in physical region 0xF0000…0xF3FFF. In B120EQ16 they are at 0xF1158 and
0xF115A.

For [84 sites](INDEX_PRESERVATION.md) a condition on **R0 at entry to the analyzed loop
section** is sufficient. Let S be its value before the first helper call. Direct branches in
the caller leading to the two selected calls leave R0 unchanged. The following offsets apply up
to the index read.

| Section and B120EQ16 address | Register save locations | Minimum R0 relative to S |
|---|---|---:|
| First helper, 0x40468 | S−2…S−1, R0 restored before each normal return | −2 |
| Selector, 0x40B5C, returning 1/2 | No saves through R0 on these paths | 0 |
| Branch to 0x4026A | S−2…S−1 | −4 |
| Branch to 0x4032C | S−6…S−1 | −8 |

Each of the two prologues reserves the final two bytes by decrementing R0. No write uses this
space before the read under study. With even S in 0xE008…0xE7FE all four sections fit entirely
in the specified stack window and preserve both counters. This interval is sufficient. Address
separation only requires the listed saves to address different physical bytes under the active
DPPs.

The outer routine's prologue (0x40726 in B120EQ16) separately saves four words and reserves two
bytes, totaling 10. If it receives initial 0xE7FE and its frame remains intact at loop entry, S
is 0xE7F4 and R0 reaches 0xE7EC on the deepest path studied. No direct far, near or relative
jumps or calls to its entry were found across the 42 images. R0 at each actual entry, depth of
outer frames and DPP changes outside the verified section remain unknown. Startup setup alone
cannot resolve this gap.

The check reads source SHAs, decodes local paths through two helpers to normal return in Ghidra
12.1.4 with C166, verifies prologues and prints outer routine and counter addresses separately
for each image. Indirect targets are excluded from traversal.

```sh
uv run python tools/verify_797_local_frames.py --headless "$GHIDRA_HOME/support/analyzeHeadless"
```
