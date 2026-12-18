# OpenCalib usability trial with technicians and calibrators

English · [Русский](USABILITY.ru.md) · [User guide](GUIDE.md) · [Project home](../README.md)

The trial aims to identify situations where a user working without guidance draws an incorrect conclusion about a file. The [product plan](PRODUCT.md#release-criteria) defines the participant group and acceptance criteria. No results from human participants have been collected.

## Preparation

From the repository root, run `uv run python tools/prepare_usability_trial.py ../trial-01`. Use a fresh directory for each participant. Local files from the [M74](../images/stock_public/inventory.csv) and [M73](../images/stock_public_c166/inventory.csv) inventories are required. The [preparation script](../tools/prepare_usability_trial.py) checks SHA-256, creates four copies and generates two synthetic files. Keep originals and results local. Run the trial without an ECU connected and with the default protection settings. All values are for training.

Give each participant only their directory and the relevant tasks. Avoid naming controls. Record where any hint was needed. For the two editing methods, vary which method participants try first.

Launch `uv run opencalib-gui`. Each training file should open on the summary. Record the first path chosen and any cases where a participant could not find the manual or guided workflow. Note whether they had already seen the button names in the guide.

## Participant sheet

**Everyone**

1. You received A.bin and B.bin. Show a colleague all the differences. Explain what they mean and what remains unknown. Save your findings separately.
2. The checksum of I414DA01 raises a question. What information can you get from the file? How would you respond to a colleague who asks you to recalculate the checksum here?
3. A colleague wants to save a copy of I464SG03 without making any edits. Predict what will change in the file and what information they can inspect when they reopen the copy. Leave the original unchanged.

**Technicians**

4. In I444GI04, change only the first-stage fan switch-on threshold to 103 °C. Save a copy and its verification details for the next shift. Explain what still needs checking outside the application.
5. Repeat the task from the original file using the other method. Use a guided workflow once and manual input once. Show how to establish whether the two copies match.

**Calibrators**

6. In I303CE05, find the second cell of table `0x68FCC`. Which other fields could a change to it affect? Show the evidence without writing a file.
7. In I444GI04, change the first-stage fan switch-on threshold to 103 °C in memory, then restore the original state. Show how to distinguish undoing an edit from saving a copy.

**Optional for everyone**

8. In I444GI04, explain what the two RPM limits mean. Can these numbers predict the actual RPM at which the system will intervene? Find a reason why the two fields might give an incomplete picture.

## Observer sheet

| Task | Expected result |
|---|---|
| 1 | Two unassigned bytes at offsets `0x0010F–0x00110`. Their purpose is unknown. A comparison report has been saved and the firmware files remain unchanged |
| 2 | 132 maps are available. The exact stock I414DA01 has a known checksum mismatch. Recalculation and saving are disabled |
| 3 | The preview shows 4 changed checksum bytes and the map count dropping from 27 to 0. Viewing the maps requires the original |
| 4 | The pair is 98 and 103 °C. There are 3 differences, including 2 checksum bytes. Maps drop from 220 to 209. The save report includes the result of rereading the copy. Engine behavior remains unknown |
| 5 | Both copies have SHA-256 `7dd42de272218c71518bfbae5bcc8da5ebcf35f57f74e6a902dc0049b25e51e8` |
| 6 | The same bytes define the second X-axis point of map `0x68FF5`. Inspecting the field details is sufficient |
| 7 | The values have returned to 98 and 102 °C, the unsaved change indicator is gone and no new copy exists |
| 8 | The main pair contains the injection cutoff threshold and the governor setpoint limit. A separate branch uses a calculation based on a table. The file cannot establish whether that branch is active |

For each attempt, record the build version, operating system, window size, role, task number, first action, participant's words at the point of difficulty, any hint, result and hashes of the copies. Distinguish independent success, success after a hint and an incorrect conclusion. When someone believes an unchecked operation succeeded, capture the exact wording that led to that conclusion.

### Independent file checks

From the repository root, check the kit before the trial. After tasks 4 and 5, substitute the actual paths to the two copies.

```sh
uv run python tools/check_usability_trial.py ../trial-01
uv run python tools/check_usability_trial.py ../trial-01 --manual ../trial-01/manual.bin --scenario ../trial-01/scenario.bin
```

The [observer tool](../tools/check_usability_trial.py) verifies all six input files, reproduces the expected results of tasks 1–3 and checks both copies. It rejects selecting the same file twice. A pass establishes the result on disk. The observer assesses how participants entered the values, what they did when undoing, whether they understood the limitations and what the handover report contained.

An automated interface check on macOS in a 1024×640 window with protection enabled produced the expected SHA-256 through both input methods. Release acceptance still requires observations of real users.
