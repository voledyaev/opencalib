# M73 Bosch: consumer-bound read-only tables

English · [Русский](REPORT.ru.md)

This report covers native slices for I373DB04 and A308DA01. See the [map groups
report](../m73_bosch_map_groups/REPORT.md) for the current 30-file / 7-group product contract
and exact inline/mirror ownership. The evidence concerns offline structure and arithmetic.
Hardware verification remains separate. The product offers strict factory read-only viewing of
four tables with fix/save disabled. All addresses below are physical offsets in a 0x90000-byte
image. Ranges exclude the right endpoint.

## Four identified tables

| Software | Type | Index r8 | Descriptor | Size | Values raw16 LE | Axis descriptor → breakpoints |
|---|---|---|---|---|---|---|
| I373DB04 | 1D | 009A | 603D2 | 16 | 73D3A | 5BC9C → inline 5BCC2 (mirror 7160A) |
| I373DB04 | 2D | 0641 | 684F2 | 8×8 | 7B978 | 5CBC0 → inline 5CBE6; 5CC48 → inline 5CC6E |
| A308DA01 | 1D | 0126 | 6BE7E | 17 | 851E2 | 68336 → inline 6835C (mirror 81A18) |
| A308DA01 | 2D | 064E | 7341C | 8×8 | 8BB28 | 685C6 → inline 685EC; 6864E → inline 68674 |

The purpose, physical units and signals of these tables remain unknown. The annotations were
established independently of I303/A303. In raw unsigned form, the first I373DB04 axis wraps
through 65535. Native verification of signed16 order and actual helper arithmetic rules out
rejecting it on unsigned monotonicity grounds. Values are retained as raw16 without an assumed
scale.

## Resolution and layout

I373DB04 initializer 19382..193D6 writes 0005:9038 to RAM E676/E678 and zero to relocation byte
E67A. A308DA01 initializer 1935E..193AA writes 0006:2548 to E674/E676. These are
**segment:offset** pairs. ST10 page<<14 would give the wrong address. Lookup 5A3A / 2D3EA
multiplies r8 by four and returns the pointer pair at `table_base + 4*r8`. Checks cover native
pointer slots and index load/CALLS bytes. Each native probe actually runs the initializer to
select RAM state. Alternate selector 189B8 in A308DA01 permits a different base 0006:4D18. The
contract for these four records applies only to the initializer-selected base 62548. The I373
selector uses the same 59038 in both E35C/E35E states, though relocation/DPP may differ.

The 1D descriptor has word +6=1, word +E=count, segment:offset axis descriptor at +12, cached
packed axis at +16 and values at +1A. The 2D descriptor has word +6=2, word +E=nX, word +10=nY,
axis descriptor pairs at +14/+18, packed RAM pairs at +1C/+20 and values pair at +24. Data is
contiguous in x with word address `values + 2*(y*nX+x)` and row stride `2*nX`. These internal
fields establish no physical types or units.

The axis descriptor contains a packed output pair at +C, word +10=bucket step, signed words
+14=first and +18=last, word +1C=N-1, secondary output pair at +1E and mirror breakpoint pair
at +22. The actual word-axis helper reads inline at descriptor+u16(+6). It also uses a separate
byte lookup LUT at the offset stored at +A relative to the descriptor. JSON guards the header,
breakpoints and actual indexed LUT separately. A similar-looking array alone cannot qualify a
descriptor.

## Executed chain

Map call sites 2164C/2001A in I373DB04 and 69FA/201E6 in A308DA01 execute the actual MOV
r8,#index followed by CALLS dispatch. Dispatch 6BC0 / 2E1DA calls lookup and branches on
descriptor+6. The 1D helpers 669A..66E6 / 2DD08..2DD48 and 2D helpers 6736..67D8 / 2DD8C..2DE22
extract the index from the high byte of the RAM word and the fraction /256 from the low byte,
returning raw16 r4. An independent integer model checked signed16 differences and shift
rounding on constant tables and negative 2D values such as FFFB.

Each image ran 120 native packed-input cases covering low/interior/high cells and fractions
0/1/128/255, also on the second axis for 2D. Whole-image snapshots matched before and after
outside FE00..FFFF (modeled SFRs/registers). I373DB04 added 48 signed-axis boundary cases using
actual 44276→6002, then an explicit PC gap to 2164C→6BC0. A308DA01 added 51 continuous boundary
cases at 69F2→2D7E6→69FA→2E1DA→6A02. Checks covered each axis point and ±1, output r4 and the
full 64 KiB of high RAM. Only four cache bytes containing packed index and original input
change. Acquisition of r9 from sensors was outside execution.

Both images passed **81 cases each** for 2D signed-axis→packed→lookup. Each axis used
first/middle/last and ±1, including saturation beyond both bounds. Actual I373DB04 axis call
slices were 2798C (index 19) and 2B766 (index 1A), then 2001A (index 641). A308DA01 used 27F8E
(index 1A), 2A766 (index 1B), then 201E6 (index 64E). Each axis slice runs an actual MOV
r8,#index plus CALLS to word-input helper 6002 / 2D7E6. Explicit PC gaps separate the three
real slices. Input r9 is changed before each axis caller. All native helper bodies run in full.
High RAM of 64 KiB differs only in two four-byte cache records, I373 F0064/F0068 and A308
F0068/F006C. Each contains the packed index/fraction and original signed16 input. ROM matches
before and after outside SFRs FE00..FFFF. Result r4 matches an independent bilinear model using
signed differences, including negative raw16 table values. The combined native total for both
images is **240 packed + 99 1D-axis + 162 2D-axis = 501** cases, plus 84 separate CPU sanity
cases.

The table lists exact selected table bindings.

| Software | index | slot (base+4*index) | pointer |
|---|---|---|---|
| I373DB04 | 0002 | 59040 | axis 5BC9C |
| I373DB04 | 0019 | 5909C | axis 5CBC0 |
| I373DB04 | 001A | 590A0 | axis 5CC48 |
| I373DB04 | 009A | 592A0 | 1D 603D2 |
| I373DB04 | 0641 | 5A93C | 2D 684F2 |
| A308DA01 | 0014 | 62598 | axis 68336 |
| A308DA01 | 001A | 625B0 | axis 685C6 |
| A308DA01 | 001B | 625B4 | axis 6864E |
| A308DA01 | 0126 | 629E0 | 1D 6BE7E |
| A308DA01 | 064E | 63E80 | 2D 7341C |

For 2D, nX=nY=8, dispatch mode (+6)=2, observed type word (+4)=2, element width is 16 bits and
row stride is 16 bytes. Both 1D tables also have observed type word 2 with dispatch mode=1.
These internal words cannot be generalized to other types. The saturated last index has
fraction=0, yet the helper reads nearby words in advance. Thus `consumer_read_guard` covers
another 2 bytes after 1D values and 18 bytes after 8×8 values. This actual lookahead read range
**represents neither additional map cells nor permission to edit them**.

CALLS/RETS use an explicit checked PC bridge. A bounded logical pair models PUSH/POP for two
known helpers. A callback model reads EXTS and actual DPP SFRs. Four special MOV Rn,[Rn]
instructions have exact-PC callbacks. Subsequent CMP/SUB overwrites flags before use. The NOP
callback does nothing. Actual hardware stack, interrupts and peripherals remain unverified.
Each run includes 42 separate move/PSW controls as a CPU sanity check with no claim to full ISA
coverage.

## Ownership map and CRC

In I373DB04 **actual code above 70000** includes 8A554..8A58C (CRC updater), 8C4CA..8C53A,
8D20C..8D25A, 8DD24..8DD3C and 8E148..8E152 (startup-referenced bodies). Between 70000 and the
CRC field lie both confirmed table data at 7160A, 73D3A, 7B978 and this code. Classifying
everything >=70000 as calibration would be wrong. In A308DA01 selected helpers are at
2Dxxx/2Exxx, with one separately checked body at 6013C..60154. Other code may exist higher up.
Ownership of descriptor 7341C and values 851E2/8BB28 is established only for the analyzed
reads.

The I373DB04 application CRC field is 8E26C..8E270 and the tail 8E270..90000 (7568 bytes). The
A308DA01 field is 8FADC..8FAE0 and the tail 8FAE0..90000 (1312 bytes). Fields are BE. The
previously established CRC normalizes 8000..17FFF to zeros. The field and opaque tail have
separate guards. There is no basis for treating the tail as calibration or the CRC-ignored
window as free data. The existing read-only module verified the CRC here without retesting the
updater.

## Reproduction and limits

`uv run python tools/audit_m73_bosch_maps.py` imports both images into temporary read-only
Ghidra projects, checks SHA against the previous boot audit, runs CFG/native checks and updates
JSON/listings. `--reuse` rechecks saved listings/guards against images without Ghidra. JSON
lists full direct CFG bodies, CALL edges and exact range SHA256. The analysis does not follow
calls transitively. Unresolved callees remain explicit rows. Root 44276 is a suffix within a
caller with no claim to a function boundary. There is no global ownership partition.

`tools/build_m73_bosch_maps.py` checks these four exact-profile records, including base
initializer, table slot, index/CALLS, full helper CFG guards, descriptor/axis/LUT/data/CRC-tail
guards and frozen native reports. Two catalogs use `bosch_indexed_readonly`, the full factory
image SHA and their own guards. The shared engine displays raw16 values and signed axes.
Purpose and units remain unknown. Writes via plan/set_map and CLI --force are rejected.
Changing the whole image invalidates the factory contract. ID similarity alone did not extend
this layout to the other 28 profiles. For 2D, display X rows correspond to native Y and display
Y columns to native X. Bytes remain untransposed with order explicit in metadata. Tests are
`tests/test_m73_bosch_maps.py` and `tests/test_m73_crc_adapter.py`. The full runtime contract
still needs the actual schedule of both axis producers, possible table base/relocation changes
and interrupts between producer and lookup. A guarded factory read-only view remains possible.
These gaps preclude writes and claims about physical map function.
