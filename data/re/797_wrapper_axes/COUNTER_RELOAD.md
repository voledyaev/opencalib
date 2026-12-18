# 797 — which bounds are checked again after a read

English · [Русский](COUNTER_RELOAD.ru.md)

Normal continuations were traced for [126 sites](INDEX_PRESERVATION.md) across all 42 factory
images. Each traversal starts at the instruction after the call following the two-word read.
Counter values on return are treated as unknown.

- **84 sites in short routines.** On normal return from either routine the caller converges on
  a single column update at 0x40B22 in B120EQ16. The return path in the caller never reads the
  old index register before that point.
- **42 sites in the outer loop.** Execution after the read leads to the column update within
  the routine itself at 0x406FE in B120EQ16. The next inner loop iteration or the outer loop
  check is reachable from there.

In both cases the processor **increments the current column word in RAM modulo 65536, reloads
the result and compares it unsigned with 4**. Taking the backward branch confirms a value in
0…3. The branch leaves the row unchecked. This check alone cannot guarantee that the next pair
lies within the 5×4 table.

If the column check fails, code proceeds directly to the same update for the **row word**, with
unsigned bound 5. In B120EQ16 the respective sites are 0x40B2E and 0x4070C. Taking the branch
confirms a new row value in 0…4. The previously confirmed path to the first read in the new row
writes zero to the column. The two short routines still require word preservation along this
path, including separate stack placement. If the row check also fails, neither branch leads to
another read.

Overflow matters. Incrementing 0xFFFF yields 0 and passes either check. A previous 3 becomes 4
and fails the column check. A previous 4 becomes 5 and fails the row check. Enumeration of all
65 536 prior words covered only instruction arithmetic and branch conditions. Actual RAM values
and iteration counts on a running ECU remain unknown.

The static graph was checked in two modes. The first stops at every subsequent call. The second
also considers normal continuation assuming return, without carrying register values or RAM
contents across the call. Neither traverses call targets. Each short routine has one reachable
return in this graph. The outer routine has one reachable column update node. Both modes reach
the corresponding node by at least one path. The check identifies no new ROM slots. [Addresses,
bounds and traversal results by SHA](counter_reload.json)

```sh
uv run python tools/audit_797_counter_reload.py --headless PATH/TO/analyzeHeadless --jobs 3
```
