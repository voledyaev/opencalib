# Bosch 797 — earlier loads of known ROM vectors

English · [Русский](PRIOR_VECTOR_LOADS.ru.md)

For 336 register transfers and 84 stack transfers from the [previous
comparison](KNOWN_VECTOR_ROUTES.md), checks covered 128 bytes before each site. Both halves of
each stock calibration slot were considered known sources, totaling 1040 slots across 42
factory SHAs. At every even offset three forms were checked, MOV Rn,#imm16, MOV Rn,mem16 and
MOV Rn,[Ri+#disp16]. Comparisons covered addresses under initial DPPs and all four
representations of the 14-bit offset with varying high bits.

In none of the 420 windows did such a load operand match the logical address of a known slot or
its second half under initial DPPs. The 560 stock calibration sites provided a positive
control. Paired indexed loads were recognized again, together covering all 1040 control slots.

Comparing only the low 14 bits left 20 matches in register transfer windows. These are 10
identical fragments, each in two overlapping windows. In B120EQ16 at 0x200A6 an instruction
loads r12 with 0x0040. The next instruction uses it as an OR mask at logical address 0xE19A.
Ghidra C166 decodes the continuation as SUBB, three POPs and RETI. No ROM slot read occurs
before RETI. All 20 bytes match across the ten images. The vector of interest would require
page 0x2F, while startup DPP0 for near word 0x0040 specifies 0x2E. The corresponding windows
also lacked an immediate load of 0x2F into a GPR or EXTP with that constant. The 84 stack
transfers had no matches even among the checked 14-bit operands.

For known slots, no local path from an explicitly specified address to these transfers was
established. The search covers a literal slot operand and a base for paired indexed reads.
Address calculation from another constant or previously loaded register, RAM transfer and loads
before the window remain open. [Positive controls, exact matches and bytes by
SHA](prior_vector_loads.json).

```sh
uv run --frozen python tools/audit_797_prior_vector_loads.py
```
