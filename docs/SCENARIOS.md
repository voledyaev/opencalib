# OpenCalib · manual edits and guided workflows

English · [Русский](SCENARIOS.ru.md) · [User guide](GUIDE.md) · [Project home](../README.md)

This document specifies tasks OC-01 through OC-05 in the [product plan](PRODUCT.md). Current features include the summary («Сводка»), the [I444GI04 wizard](../src/opencalib/fan_scenario.py), a [save preview](../src/opencalib/save_preview.py), dependency checks on the maps tab («Карты») and a [handover report](../src/opencalib/handover.py). See the [user guide](GUIDE.md) for instructions and the predefined sets on the functions tab («Функции»). A general workflow selector and additional wizards are still proposals. Russian text in quotation marks identifies controls in the current interface.

## Two checks without writing

- **Identify a byte.** Open a stock I303CE05 image and enter `68FCE` on the edit-by-offset tab («Правка по адресу»). Leave the replacement empty and select «Проверить адрес…» (Check address). The report should identify cell 2 of map 0x68FCC and X-axis point 2 of map 0x68FF5. The inspection window has no Apply button. For an unknown file, the editor can still show the byte even if its purpose is unknown.
- **Check what the next technician will receive.** Open a stock I464SG03 image and select «Проверить изменения при сохранении…» (Preview save changes) on «Сводка». Even without manual edits, checksum recalculation will change 4 bytes and the number of maps available after reopening will fall from 27 to 0. Close the window. The original file, in-memory image and history should remain unchanged.

## One task, two paths

A request to change the first-stage fan switch-on threshold provides a reproducible example. The specialist supplies the value. The program does not choose it from the vehicle model. The test below uses a stock I444GI04 image.

| Step | Manual edit | Guided workflow |
|---|---|---|
| Find the action | «Параметры» → «Вентилятор охлаждения» (Parameters → Cooling fan) | «Сводка» → «Изменить пороги первой ступени вентилятора…» (Summary → Change first-stage fan thresholds) |
| Understand it | Field details show both thresholds, the correction and the other channel | «Что требуется изменить?» asks whether to change switch-off, switch-on or both. The wizard explains that the second stage will stay unchanged |
| Enter values | Labeled inputs show the entire pair | Only the selected fields require input. The summary shows the remaining values, which stay unchanged |
| Review | Shared preview | Same preview with an explanation of the task |
| Finish | «Применить к образу» → «Сохранить как…» (Apply to image → Save as) | Confirm → «Изменения» (Changes) → «Сохранить как…». Undo remains available until saving |

Example of the intended preview

> **First-stage fan · I444GI04**
>
> Switch-off stays at 98 °C. Switch-on changes from 102 to 103 °C.
>
> When the −2 °C correction applies, the calculated thresholds will be 96 and 101 °C.
>
> Second-stage thresholds stay at 99 and 104 °C.
>
> **Saving** will change 1 parameter byte and 2 checksum bytes. There are no other differences from the original.
>
> **Back** · **Apply to image**

These figures are test inputs. Never store them in a workflow as recommended settings. When the image already contains edits, show the new differences from the current image separately from the cumulative differences relative to the opened file. If a dependency has not been established for this version, omit the calculation and explain why.

## Initial workflows and limits on automation

| Priority | Workflow | Conditions and result |
|---|---|---|
| First | Check an incoming file | Works without field definitions. Show size, hash, recognition, checksum or reason verification is unavailable, and permissions for each operation. Allow selection of a second file. No writes or automatic repairs |
| First | Change first-stage fan thresholds | Start with the I444GI04 reference. Require a confirmed first-stage association, units in °C, access to both fields and permission to save. Show other channels and the effect of the correction where known |
| Available for inspection | Analyze RPM thresholds | «Сводка» → «Разобрать пороги оборотов…» (Analyze RPM thresholds) and `opencalib rpm file.bin` distinguish the injection cutoff from the governor limit. Show the difference, fields and known dependencies. Leave selection of the setpoint to the user |
| Later | Apply a known set of changes | Assess eligibility separately for each profile and task. On a mismatch, show expected and actual values. An exact match to the proposed result means “Already applied”. A mixed state needs investigation |

[RPM analysis](../src/opencalib/m74.py) reads the current values. Among the reference files, 90 production M74 images show one pair and 29 show two with a [selection condition](re/m74_rpm_selector.md). I444GI04 also identifies a branch that calculates a value from a table. Stock I414DA01 uses [its own limits and curve](re/i414_rpm.md). Analysis becomes unavailable when the profile can no longer be confirmed. A matching parameter name on M73 does not establish that its fields have the same meaning as on M74.

Changing a diagnostic monitor does not establish that a fault has been repaired. Keep automatic disabling of diagnostics, bulk copying of maps between versions, workflows with unknown units and executable script imports outside the first release. Keep expert operations distinct in manual mode.

## Implementation rules

**Workflow definition.** Include a stable ID and version, purpose and exclusions, testable eligibility conditions, parameter keys and field names, required units, sources of evidence, validators, permitted change ranges and a verification procedure. Reference the shared [parameters](../src/opencalib/params.py) and [field definitions](../src/opencalib/markup.py). Keep addresses, formulas, supported image lists and confidence levels out of individual forms. A shared key alone cannot establish compatibility across families.

**Change plan.** Calculate the plan from a snapshot of the in-memory [Firmware](../src/opencalib/core.py) and bind it to the snapshot hash and source file. Include user input, expected original bytes, proposed values, affected dependencies, checksum changes and reasons for refusal. Show the meaning and number of differences first, with addresses available on demand. The CLI should expose the same plan without requiring a file write.

1. **Resolve any draft.** For an unfinished map, offer to apply it, discard it or return. Cancel preserves the draft and selection. Applying creates a new baseline for the calculation.
2. **Check eligibility.** Account for the checksum profile, state of the definitions, confidence in individual fields and read-only restrictions. Explain unknown or unsuitable profiles and show the available inspection options. Workflows cannot disable protection.
3. **Calculate on a copy.** Reuse validation for parameters, predefined sets and linked structures. Reject conflicting changes to one byte before applying anything. For identical replacements, keep both reasons and count the byte once. Verify that all differences are confined to permitted ranges and checksum fields.
4. **Apply atomically.** When the snapshot changes, recalculate and show the plan again. Discard stale confirmation. A no-op adds nothing to history. Failure at any step preserves the bytes and log. One undo reverses the entire successful in-memory operation.
5. **Save separately.** Verify that the source on disk has not changed and that the destination is distinct, including aliases through links. Use the common save logic to prepare and check the file before replacement. Reopen it after writing and compare size, SHA-256, checksum and expected values with the plan. A mismatch must preclude a success message. Distinguish “File not created”, “Copy written but verification failed” and “Copy verified but report not saved”.

**Handover report.** Include application and workflow versions, the basis for recognition, sizes and hashes of both files, checksums before and after, fields and units, number of unique changed bytes, unexplained ranges, restrictions after reopening and the verification result. Manual mode lists operations in place of a workflow name. A report grants no permission to program a particular ECU.

The Changes tab («Изменения») provides a report on the last verified pair. It excludes subsequent in-memory edits. The comparison window and `compare --report` can report on any pair of files. In that case, edit history and post-write verification are unknown.

## Developer acceptance cases

| Input | Expected check |
|---|---|
| I444GI04 with identical input through both paths | Compare the bytes directly. The example above produces exactly 3 differences after saving, unchanged second-stage values and a matching checksum |
| I414DA01 with the original mismatch | The report explains the exception, saving is disabled and the original SHA-256 is preserved |
| I464SG03 without manual edits | Inspection leaves the file untouched. The preview shows checksum changes and loss of the catalog |
| Reversed thresholds or a value too large for its field | Identify the invalid field. In the first-stage fan workflow, reject switch-off above switch-on. Do not generalize this rule to other parameters |
| Any valid plan followed by a manual edit | The old plan is invalid. A new confirmation shows the updated differences |
| Source changed under the same name, occupied destination, link to source or write failure | The source stays intact. If the operation fails before replacement, an existing destination stays intact and in-memory edits remain available |
| Partially matching set, cell overlapping an axis or canceled preview | No partial operation. The user sees the reason and retains the working context |

Give a new workflow its own button only when it simplifies a decision that currently requires knowledge of the field definitions and has reproducible positive and negative examples. A manual form is enough for a self-explanatory field without dependencies.
