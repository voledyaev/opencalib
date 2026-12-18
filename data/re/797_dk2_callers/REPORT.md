# DK2 recipe through history to index 33 · scope of native verification

English · [Русский](REPORT.ru.md)

B120EQ16 and B122HR91 completed 174 scenarios and 1740 visits, including 602 dispatcher calls and 110 activation entries. Results matched the independent model. Checks against original bytes covered 3698 CFG instructions. Each image's ROM ran in Ghidra Emulator. Hardware was not tested.

## Measured result

Three variants ran with **factory source selector=1**. These used stock bytes, four class bytes only or the complete existing recipe (4 class + 18 application bytes). Positive cases require **liveWord33.bit0 already set to 1**. At service gate=1 the sequence history → scan → dispatcher(33) → activation → reply/serializer creates a pending cache record for index 33 with class 3. Mode 7 selects the actual buffer `048000000000`. The live word becomes `7003`. This does not establish event creation from FD52.

The clean0 control starts with liveWord33=0 and no cache. Even when the dispatcher receives `6002`, activation is skipped, no cache is created, bit 0 stays clear and the buffer stays zero. Service gate=0 allows entry into activation without creating a cache record. State becomes `6003` and the buffer remains zero.

In cold/thermal 0 tests on both profiles, stock and classes-only first trigger on visit 9 and full on visit 8. At thermal 50 on HR91, stock/classes-only make no dispatcher call in 10 visits (stock threshold 48). Full calls on visit 8 (threshold 56). In positive cases with live bit 0 already set, the full recipe **retains an active index 33 record**. EQ16 selector 0 skips this raw thermal threshold. Prior history 3 produces a call on visit 1 even with an inactive current producer. One-sided history 1 produces none in 10 visits.

Separate controls preset old cached classes 0 and 3. The cached class is retained. Mode 3 selects the confirmed record and yields the same buffer. Mode 7 skips it. Classes-only and stock yield identical results in this chain. Class source 0/1 and service gate 0/1 were tested separately. Entering activation does not imply record creation.

The edits change indices 15, 16, 19 and 31 only. Index 33 remains EQ16 `B9A1F=3` or HR91 `B99FA=3`. All four LE report words for index 33 equal `0480` (EQ16 `BC404..BC40B`, HR91 `BC5DE..BC5E5`).

## Image-specific code and execution limits

| Segment (end exclusive) | B120EQ16 | B122HR91 |
|---|---|---|
| app producer | 3C8B2..3C978 | 3E5FC..3E6D6 |
| history/scan | 4148C..414F8 | 4354C..435B8 |
| literal index 33 CALL | 414E8 | 435A8 |
| dispatcher | 4559C..4565E | 475F8..476BA |
| activation | 448AA..44D34 | 46906..46D90 |
| reply | 463D0..46562 | 4842C..485BE |
| serializer | 4658C..4660E | 485E8..4866A |

An explicit PC transfer connects application code to history across two bounded entry points without replacing computed outputs. From history through scan/dispatcher/activation, native CALL and return paths execute with explicit emulator transfers for returns. Reply and serialization start separately using the resulting cache. Scheduler order and the full enclosing caller remain unverified.

Each profile runs 87 scenarios of 10 visits each. For each recipe variant, 29 scenarios cover four histories × cached absent/0/3 × class source 0/1, clean0 for each history and one service gate 0 control. The model checks the application counter/FD52, history/scan, arguments and call counts, live word, cache presence/class/counters and report selection and bytes. Cache checks also rely on earlier native verification in `797_dk2_cache`. No new independent model covers all 38 cache bytes.

Initial and final Program SHAs matched. Emulator ROM deliberately contains recipe and input overlays despite unchanged source files and Program. The guard compares ROM-like `0..D0000` except user stack `9F80..A080` and modeled SFR/ESFR `FD00..FFFF`. FD52 and FD64 are checked separately. The model restores r0 to A000 and simulates actual DPP reads. Other SFR preservation and real startup/DPP/scheduler context remain unverified.

## Static evidence for four other callers

`*_local.json` contains complete function bodies with 1835 byte-checked CFG instructions. These four functions were not executed natively in this round.

| Class index | EQ16 body / CALL | HR91 body / CALL | Raw gates |
|---|---|---|---|
|31|2F80E..2FC24 /2FC1A|312BA..316D0 /316C6|Option 87F0.4/8820.4, SFR FD10.8/FD12.2 selects the branch|
|19|33E86..341A6 /34190|345DE..348FE /348E8|`F8A0<B0A24` and `F40F8>B0A2B` / `F80E<B0A7C` and `F4114>B0A83`, option 87F0.8/8820.8|
|15|A0980..A0CE6 /A0CCE|A0430..A07A0 /A077E|Option 87F0.7/8820.7 and local lookups/state. This body also handles 17 separately.|
|16|A753E..A764C /A7576,A75BC|A70D8..A71E6 /A7110,A7156|Option 87F2.7/8822.7, live.bit1, readiness 9180/91B2 and counter 917E/91B0. This body also handles 18 separately.|

No direct read of FD52 or the local window flag was established in these bodies. **An indirect link via helpers or upstream code remains possible.** This application chain directly consumes 2 of the 18 application bytes (counter and thermal threshold). The 16 window bytes belong to a separate previously measured consumer. A continuous link from window/FD52 to all four DK2 callers remains unknown.

## Interpretation and reproducibility

Measurements establish raw index 33, class 3, words 0480 and the native serialized buffer. The [Bosch OBD1000 manual](https://www.boschdiagnostics.com/sites/default/files/documents/OBD1000%2520MNL%2520Rev%2520A%2520Bilingual-Codes.pdf) associates standard P0480 with fan 1 control circuitry. This possible interpretation does not establish the physical meaning of firmware raw 0480, DTC transport or a link to the four DK2 classes. Physical DK2 deactivation remains unproven.

`manifest.json` records SHAs for final runner/Java sources, original profiles, evidence and dependencies. `*_native.json` records the final guarded PASS. `*_closure.json` contains the dispatcher closure required by the runner. `*_local.json` covers the four static callers. A removed prototype guard incorrectly treated modeled FD52 as immutable ROM. No firmware anomaly was established. Images and shared product/source/docs remained unchanged.
