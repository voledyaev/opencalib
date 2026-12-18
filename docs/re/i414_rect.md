# I414DA01 · Five matrices on shared 6×7 axes

English · [Русский](i414_rect.ru.md)

Four matrices govern the state and step size of word BBC2. A fifth supplies the phase offset target in another routine. All use word BC02 on X with nodes 450…1950 and [engine speed BBDC](i414_rpm.md) on Y with nodes 840…3400 rpm. The physical meaning of X and the subsystem associated with BBC2 remain unknown for these consumers.

| Cell data | Factory cells | Tested role |
|---|---|---|
| 0x86ECA | s8, all 42 equal 0 | Signed base term of the threshold E00C2C |
| 0x86EF4 | u8, 33…49 | Large step for BBC2, cell ×16 |
| 0x86F1E | u8, 5…46 | Small step multiplier BBC2, scale 1/128 |
| 0x89B02 | u16, 132…147 | Comparison threshold base E007B2 |
| 0x89B56 | u16, 512…957 | Target shift of the four phases in a 960-count cycle |

## Threshold and two steps BBC2

C1A82C returns the signed byte of the first matrix and stores it in E00C2D. From s8 E00C2B and u8 E00C27, the sum with the upper boundary 127 is formed. The code adds the matrix byte, saturates to −128…127 and stores the result in E00C2C. In one state-machine branch, C1AB80 compares u8 from C5FC to the signed E00C2C. In another, C1ABCC compares the magnitude of E00C2C to C5FC. In the stock image, the contribution of the map is zero in all nodes.

C1A84E saves the 0x86EF4 result in RH0 and copies it in E00C26. When FDCE.2 is set, C1ACB8 selects the RH0 × 16 step. When FDCE.2 is clear and FDC4.9 is set, a small step from RL6 is selected, in other cases the step is zero. At FDA6.0=1, the step is added to the previous BBC2, otherwise subtracted. The code then restricts the result from the bottom to the working word R9, from the top to the factory word 0xA000. A separate branch of R8.1 substitutes 0x8000. For example, in the first node, a large step is equal to 528, with the original 3000, you get 3528 or 2472.

In C1AA72, the 0x86F1E matrix scales the intermediate G coefficient. A small step is equal to `(G × cell + 64) div 128`, written in E00C25, and stored in RL6. G itself is equal to `(A × B + 128) div 256`, where B is the result of the E00C1B curve (all five factory nodes are equal to 128). On branch FDF0.1=0, the value of A comes from the E00C24 curve. At E00C24=100, it returns 17, so G=9. In the first node, a small step is equal to 0, and a cell value of 46 gives 3. The value of A on the alternative branch is formed separately.

C1AAC0 reads 0x89B02. With the E00D2A index from 0 to 4, the signed word from the B954 + 2× index is added to the result. For other indices, zero is added. In the stock image E007BA receives the sum clamped to 98…149. FDA6.1 receives the condition E007B2 ≤ E007BA. At the first node, 134 with correction −70 gives a threshold of 98. Without correction it remains 134. The code has a 179 substitution branch at unsigned `ROM[0x804A0] > RAM[BD66]`. The factory word on the left is zero.

## Separate phase target

C3660C reads 0x89B56. From the previous E00884, the code moves to the target according to the sign of the 16-bit difference. Growth is limited by a byte of 0x804F1 (255), decline by the smaller of it and E00DBD. When the remainder is less than or equal to a step, the goal itself is accepted. In C36682, the FDFC.14 working flag is compared to the C510. If the value of the flag is greater, the previously selected R8 is retained. The result is copied to E007AE and E00884.

According to C3669A…C366EE, the firmware subtracts this displacement from the four reference values 24, 744, 264 and 504, adding 960 with a negative result. The resulting values are written in BBBE, BBBC, BBBA and BBC0, respectively. For target 512 and the former E00884=0, the displacement of 255 and the four references 729, 489, 9 and 249 are obtained. This chain establishes neither physical output assignments nor a conversion from counts to degrees.

## Reproduction and boundaries

From the OpenCalib root run `python3 tools/audit_i414_rect.py --headless /path/to/support/analyzeHeadless` with the project's C166 module for Ghidra 12.1.4. SHA-256 factory I414DA01 and standard interpolator calls are checked. Individual sections of consumers are executed under clearly defined states of branches. This checks their local arithmetic and conditions, but not the frequency or reachability of each state on the vehicle.

On all 42 coordinates, the signed sum and the next branch of comparison, directions and methods of step selection, the 4 and 5 indexes, equality at the threshold, the transition to the phase goal on both sides and the preservation of the alternative R8 are checked. In addition, one node of each map is replaced in the emulator memory and checked again. In the mode with markers, the lower saturation of the signed sum is checked. The result is `I414_RECT_OK 1204 PASS`. The stock file is open only for reading.
