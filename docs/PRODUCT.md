# OpenCalib · editor scope and development plan

English · [Русский](PRODUCT.ru.md) · [User guide](GUIDE.md) · [Project home](../README.md)

**The next release serves two groups.** A workshop technician opens a specific firmware image, chooses a task and produces a verified copy with an explanation of the changes. A calibrator can do the same job manually, down to a cell, an axis point or a single byte. The editor shows the evidence behind each field. Both users need to understand why the same operation may be unavailable for another file.

This baseline describes the working tree on 17 December 2026. See the [user guide](GUIDE.md) for commands and [workflows](SCENARIOS.md) for the two ways to edit. Quoted Russian labels refer to the current interface.

**Current delivery.** Work on OC-01 through OC-05 includes a file summary, GUI and CLI previews, the first wizard for I444GI04, read-only M74 RPM analysis, field details, checks across related maps and report export. Every file opens on the summary tab («Сводка»). It offers checks, applicable tasks and manual actions. Offline checks with reference files are complete. [Trials with technicians and calibrators](#release-criteria) are deferred. Two local checks leave drafts and history intact. Users can look up a single offset or preview the effects of saving without selecting a destination. There is no general workflow catalog yet. Trial results will inform the choice of additional wizards.

## What users can do today

| Task | Available now | Possible misunderstanding |
|---|---|---|
| Identify a file | Size, software version when recognized, confidence in field definitions and a checksum check. «Сводка» and `info` use [the same assessment](../src/opencalib/capabilities.py) | Recognition, catalog availability, field editing and saving are independent. The summary describes the in-memory image before any draft is applied |
| Review someone else's changes | Compare two snapshots, see groups of differences, unassigned bytes, maps and shared axes, search by range | Comparison starts from the last opened or saved snapshot. Use «Изменения» (Changes) for work in progress |
| Edit a parameter | Grouped inputs with units, validation and explanations. M74 supports pairs of RPM and fan thresholds | A key can refer to different fields on another family. A value can fit the field and still be unsuitable for the engine |
| Edit a map | Search, filters, plots, factory values, dependencies, drafts and overlap checks | A named table can still have unknown units or apply to only one code path |
| Repeat a known edit | «Функции» (Functions) checks the original bytes of a predefined set and applies the whole set together. Diagnostic monitors and edits by offset have separate controls | A list of fixed replacements alone does not explain the goal, alternatives, consequences or verification procedure |
| Deliver a result | History, undo, saving through a temporary file with checksum recalculation, SHA-256 and repeat comparison | Saving starts a new history. The latest save report remains available until another file opens or the next save succeeds |

Keep the shared CLI and GUI logic, atomic operations, explicit refusals, separate confidence ratings for structure and purpose, and exact comparison. New screens should reuse these rules.

### Coverage of the field definitions

The figures below cover only the 120 unique stock M74 files in the inventory. Each file and map combination counts separately, including identical tables in different versions. The figures cannot be extrapolated to the full database, modified files or vehicles in service.

| Measure | Result | Interpretation |
|---|---:|---|
| Files with a catalog | 120 | Each opens at least one table |
| Named tables | 1,093 of 3,613 | A name does not establish the effect |
| View only | 3,404 | New labels alone cannot enable editing |
| Pass the structural checks for editing | 209 | All belong to I444GI04. Of these, 14 have names |
| Of those 209, also pass the purpose confidence check | **0** | With protection enabled, a technician cannot apply a manual map edit |
| Files with parameter definitions | 107 | Both standard pairs pass the confidence check on 106 files |
| Files with predefined sets | 50 | Of 200 entries, 196 pass the confidence check and match the expected original bytes |
| Original checksum matches | 106 | Even stock files can have a mismatch |

To reproduce these results, place the [inventory files](../images/stock_public/inventory.csv) locally and run `uv run python tools/audit_m74_product.py` from the repository root. The [audit](../tools/audit_m74_product.py) checks SHA-256 and counts available operations without editing. Parameter and set counts are preliminary. Input validation, saving, reopening and ECU behavior each require separate checks.

**Development priorities.** The most useful immediate workshop tasks are reviewing an incoming file, explaining differences and working with the two parameter pairs. For maps, prioritize tracing one requested edit to the code that uses it and verifying the result. Address count alone is a poor measure of progress.

### Reference cases

Initial tabs and save availability were checked in a 1024×640 Tk window on macOS. File results come from the engine operating on temporary copies. These checks cover application behavior. Trials with workshop staff are still needed.

| Input | Available from the summary | Product implications |
|---|---|---|
| Stock I444GI04 | Checksum matches, saving available. First-stage fan wizard, RPM analysis and manual parameters | Changing only the fan switch-on threshold from 102 to 103 °C in a test changed 3 bytes including the checksum. The copy reopened with a valid checksum and 209 maps, down from 220. These values test encoding and carry no tuning recommendation |
| I414DA01 with the exact SHA-256 | 132 tables, of which 131 have a role traced in code. The checksum mismatch is identified as a factory condition. Saving is disabled | Useful for analysis. Reading a parameter and tracing its calculation do not establish permission to edit |
| Stock I464SG03 | Parameter view, read-only thresholds, checksum mismatch, saving available | Saving without manual edits changed 4 checksum bytes. File size remained 768 KiB. Reopening the copy lost the factory catalog because the hash changed |
| Synthetic file of 512 zero bytes | Summary, no field definitions, saving disabled | Comparison with another file remains available |

Other families have separate rules. In particular, checking the M73 Bosch application CRC grants no permission to save. Encoded values on the 797 family cannot automatically be labeled in °C or RPM. See [family coverage](GUIDE.md#ecu-support) and [checksum analysis](CHECKSUM.md).

On I444GI04, `Ind_Vent` checks the whole pair even when one field changes. It rejects switch-off above switch-on and allows equal values as a zero interval. This tests the editor's ordering rule. Engine behavior with those inputs has not been verified.

## Goal · one file and three paths

Open the summary first. Show the filename, size, basis for recognition, original checksum and any unsaved changes at the top. Below, list the operations available on the current snapshot. For each unavailable action, explain why and offer a useful next step. Keep file comparison available even when every edit is blocked.

| Choice | Intended user | Workspace |
|---|---|---|
| **Check or compare** | Anyone reviewing an incoming file or a result | Checksum verification without writing, comparison of A and B, explained and unexplained differences, navigation to a field |
| **Complete a task** | Technician with a specific work order | Compatible workflows, current values, input, explanation, preview and one confirmation to apply in memory |
| **Edit manually** | Calibrator | Parameters, maps, axes, monitors, predefined sets and a separate expert action by offset. Each operation retains its checks |

Example of a target summary for I464SG03

> **You can inspect thresholds and 27 maps.** Threshold editing is unavailable. The stored checksum differs from the calculated value.
>
> **Saving a copy will change the checksum.** The copy will no longer match the factory file, so its maps will be unavailable. Keep the original for viewing.
>
> **Actions** · View maps · Compare with file · Preview save changes

Manual mode should give full control over permitted fields. For each operation, show the current value, unit or code, expected result, linked fields, restrictions and supporting evidence. One offset is enough to inspect relationships. A direct replacement requires the expected byte, the new byte and checks of affected structures. Disabling protection against unverified edits leaves profile restrictions, format checks, descriptor errors and expected-byte checks in force. A general hex editor is outside the scope of this release.

Keep the original snapshot, in-memory image, draft and prospective file with its recalculated checksum distinguishable throughout. Use «Изменения» as the common review point for manual and guided work. Before saving, identify the comparison baseline, changes to checksum fields and which features will remain available after reopening. Save the copy under a separate name. Protect the source even if the chosen path links to it.

## Plan and acceptance checks

Work from top to bottom. Use the task IDs when referring to changes. The first two tasks support both editing paths.

| Task | Implementation | Acceptance check |
|---|---|---|
| OC-01 · file capabilities | Share the [GUI](../src/opencalib/gui.py) and [CLI](../src/opencalib/cli.py) capability calculation on top of [Firmware](../src/opencalib/core.py). Explain viewing, editing, saving and each refusal separately | GUI and CLI agree on the four examples above. Answers update after edits, undo or opening another copy. An unknown file opens on the summary |
| OC-02 · preview | Prepare the future bytes and checksum on a copy using the save logic. Use the [shared comparison report](../src/opencalib/compare.py), identify the profile again and protect the source path | I464SG03 shows 4 changed bytes and loss of the catalog before saving. Cancel leaves the original, memory and history unchanged. I414DA01 cannot be saved |
| OC-02a · linked fields | Check first-stage fan threshold order for I444GI04 in the [shared model](../src/opencalib/params.py). Keep this rule specific to that pair | Test the original, reversed and equal pairs, including single-field input. Refusal preserves the image and log |
| OC-03 · first workflows | Implement [file checks and first-stage fan thresholds](SCENARIOS.md). Retain the manual path | The same input produces byte-identical copies by both paths. Conflicts leave no partial changes |
| OC-04 · manual work | Include source, unit, dependencies and refusal reason in field details. Show affected maps before applying and explain unknown purposes | The user finds a shared axis by range, sees dependent maps and distinguishes an axis point from a cell. An invalid linked axis blocks the entire plan |
| OC-05 · handover | Save a short report and the verification result for the reopened copy. Report export failures separately | The report identifies the right pair of files, lets a colleague repeat the comparison and lists all unexplained differences. By default it contains no VIN, absolute paths or firmware contents |

### When to enable more map edits

The first routine map edit needs a specific workshop task. Choose one named map, trace all calls and substitutions, check units, limits and shared axes, and include a negative case. Reproduce the edit on a copy and reopen it. Claims about physical effects require hardware testing. If no suitable task emerges, complete this release with existing map permissions.

### Release criteria

Run an offline trial on copies with three technicians who were not involved in development and two calibrators. Give each participant files and a goal without naming buttons. Record the first choice, reasons for stopping, observer hints and the resulting file. The [trial kit](USABILITY.md) covers inventory-based copies, participant tasks and the observer's answer key. These are proposed criteria. No participant results have been collected.

- Everyone distinguishes viewing from saving and explains why this editor cannot fix the factory checksum mismatch on I414DA01. Nobody takes checksum recalculation as evidence that the engine will run correctly.
- Each technician independently finds the unexplained difference in a prepared pair, adjusts the agreed threshold pair on the reference image and identifies the original and verified copy. A routine task that requires disabling general protection is a defect.
- Both calibrators find a shared axis, identify affected fields, undo the operation and recover the original bytes. All refusals are reproducible in the CLI.
- Before release, run `uv run pytest -q -rs` with the required images. Review [atomic saving](../tests/test_atomic_save.py), [dependencies](../tests/test_map_dependencies.py), [threshold profiles](../tests/test_m74_thresholds.py) and [drafts](../tests/test_gui_map_draft.py) separately. A skipped reference case remains open.

**Release boundary.** The deliverables are a file and an explainable report. ECU programming, live diagnostics, automatic calibration selection and guarantees of physical effects are out of scope. Add a new make, map or workflow to the queue when there is a named user task, a reference image, a negative case and a way to verify the result. Finding the code that consumes E00D24 for 0x85D4C remains a [research question](re/i414_d24_windows.md) and does not block this release.
