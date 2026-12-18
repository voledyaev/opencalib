# OpenCalib user guide

**English** · [Русский](GUIDE.ru.md) · [Installation](../README.md#run-from-source) · [Editing workflows](SCENARIOS.md)

OpenCalib works on local binary images. Use a separate tool to read the ECU or to
program it. The editor cannot establish that a file belongs to the vehicle on the
bench or that a proposed value is suitable for its engine.

The application currently uses Russian. The labels below match the controls you
will see. Run the examples from the repository root after `uv sync --locked`.
Use your own images in place of the example filenames.

## Start with the file

Choose **Открыть прошивку…** (Open firmware). On **Сводка** (Summary), read
the software ID, size, checksum status and available actions. You can also run
`uv run opencalib info firmware.bin`. Recognition, checksum support, an editable
parameter and a map catalog are separate capabilities.

| Goal | Desktop control | Command line |
|---|---|---|
| Browse ECU profiles without a file | — | `uv run opencalib db` |
| Check a checksum | Сводка | `uv run opencalib check firmware.bin` |
| Compare saved images | Сравнить с файлом… | `uv run opencalib compare original.bin edited.bin` |
| Read scalar values | Параметры | `uv run opencalib get firmware.bin` |
| Inspect M74 RPM thresholds | Разобрать пороги оборотов… | `uv run opencalib rpm firmware.bin` |
| Find calibration tables | Карты | `uv run opencalib maps firmware.bin` |
| Look up a file offset | Правка по адресу | `uv run opencalib raw firmware.bin 0x80073` |
| List diagnostic monitors | Мониторы ошибок | `uv run opencalib dtc firmware.bin` |
| Inspect supported identity records | CLI only | `uv run opencalib passport firmware.bin` |

The first command lists profiles in the database. It cannot identify an image
until you supply one. To check what a particular subcommand accepts, append
`--help` to the subcommand, for example `uv run opencalib map --help`.

## ECU support

These are the limits of the reviewed files. The number of checksum profiles is
not a count of engines tested on hardware. The [inventories](../images/) give
the hashes of reference files where available.

| Family | Offline evidence | Limits |
|---|---|---|
| Production M74 and M74 CAN, XC2765X | Checksum and monitor layouts in 119 production images | Parameter and map coverage varies by image. Some catalogs require the exact original file. |
| Preproduction M74, I414DA01 | Checksum inspection and factory data tied to an exact SHA-256 | Read-only. A discrepancy in the reference image does not enable repair. |
| M74K and Itelma M73, ST10F27x | Checksum and monitor layouts in 17 images | Checked presets do not establish the meaning or units of all scalar fields. |
| Bosch M73 | Application CRC32 verification on 30 files | Read-only. Files sharing one software ID can have different layouts. |
| 797+ database group | 42 canonical checksum profiles with 48 blocks per profile | No monitor editor for this group. Some parameters use raw codes without confirmed physical units. |

A shorter file, a modified program or a different descriptor can change what
OpenCalib offers. Keep the original. For example, recalculating the checksum
of a factory I464SG03 changes four bytes. The copy then loses access to all
27 factory-bound maps. This is visible in the save preview.

See [checksum verification](CHECKSUM.md), the [I444GI04 reference](I444GI04.md)
and the [product scope](PRODUCT.md) for the evidence behind these limits.

## Confidence labels

| Mark | Meaning | How to use it |
|---|---|---|
| `++` подтверждено | Checked against a reference image and independently supported by firmware analysis | Read the field-specific notes for what the analysis established. |
| `+` сверено | Factory bytes match the definition | Check the purpose and units independently. |
| `?` не проверено | Verification is incomplete | Review the source and current bytes before considering an edit. |
| `!` гипотеза | The structure is known but its interpretation is provisional | A valid layout does not establish a physical effect. |
| `!!` неизвестно | Only offsets are known | Look for overlapping structures before working with individual bytes. |

The database marks partly checked profiles with `~`. Inspect the confidence of
the specific parameter or preset. The GUI enables **Блокировать непроверенные
правки** (Block unverified edits) each time you open an image. In the CLI,
`set` and `disable` require `--force` for unverified entries, including dry runs.
Confirmation cannot override an unsupported checksum, a read-only profile, a
changed code reference or a structural conflict.

## Compare two files

Open the original and select **Сравнить с файлом…**. The left side is the
snapshot from the last open or save. The right side is the selected file on
disk. Your unsaved work stays in the editor. Use **Изменения** (Changes)
to review it separately.

```sh
uv run opencalib compare original.bin edited.bin --cells
uv run opencalib compare original.bin edited.bin --all-ranges
uv run opencalib compare original.bin edited.bin --report comparison.txt
```

Start with lengths, SHA-256 hashes and checksum results. A single byte may
belong to multiple fields. The total counts each byte once. Map row and
column numbers in comparison reports start at one. Use `--cells` for cell
details and `--all-ranges` for the complete list of unassigned ranges.

**Отчёт…** (Report) exports a UTF-8 comparison including all unassigned
ranges. It omits local paths and passport values. A comparison alone cannot
tell you which operations produced a file. For a record of changes and the
post-save verification, choose **Изменения → Отчёт о сохранении…** before
opening another image. This report describes the last verified copy. If
export fails, choose another destination without saving the image again.

## Edit parameters manually or use a wizard

On a supported I444GI04, **Изменить пороги первой ступени вентилятора…**
opens a guided review of the first-stage fan thresholds. Choose one or both
values and inspect the pair before applying it. The correction and second
channel are shown for context. The second channel stays unchanged. Undo
reverts the pair together.

For the manual route, choose **Параметры → Изменить…**. Check the units
and the role of each slot. The fan switch-off threshold cannot exceed the
switch-on threshold on I444GI04. Other profiles can use different rules.
The [worked example](SCENARIOS.md) compares the manual and guided results.

```sh
uv run opencalib get I444GI04.bin Ind_Vent
uv run opencalib set I444GI04.bin Ind_Vent - 103 --dry-run
```

The example exercises the preview only. The dash preserves the first slot.
The value is a test input, not a calibration recommendation. Use the exact
parameter key or an unambiguous part of its title. An empty or ambiguous
name cannot select a parameter for editing. The CLI warns about entries
outside a suggested range. Values that do not fit the field are rejected.

For `Ind_FuelOff`, read the slot labels before interpreting the pair. The
I444GI04 injection cutoff and RPM regulator limit have different roles.
An M73 profile may instead describe two thresholds for one flag. The
`rpm` command inspects recognized M74 behavior without writing a file.

## Maps and shared axes

Use **Карты** (Maps) to search by name, code or file offset. A plain offset
can also match a map identifier. Prefix a query with `@` to restrict the
search to cell and axis storage. The endpoints of a range are inclusive.

```sh
uv run opencalib maps I414DA01.bin --at 0x87B31-0x87B34
uv run opencalib maps I414DA01.bin --search @0x87B31-0x87B34
uv run opencalib maps firmware.bin --changed
uv run opencalib map I444GI04.bin 0x87226 --stock
uv run opencalib map I444GI04.bin 0x87226 --diff
```

The first two commands find the same three X-axis points on each of seven
curves in the reference I414DA01. On **Адреса и связи…** (Addresses and
links), check which other maps actually share bytes. Membership in the
same functional group alone does not imply shared storage.

**График…** (Plot) displays the factory values, the in-memory image and
the draft at their respective axis points. In the CLI, `--stock` shows
factory data on factory axes. The `--diff` view compares values by index
on the open image's axes. Both views are read-only.

For editable tables, `map --set` accepts a zero-based index or a row and
column separated by a comma. Use `--set-x` and `--set-y` for axis nodes.
An index can be a range such as `3-5` or an explicit `*` for all entries.
Quote expressions containing shell metacharacters. Use `=` for assignment,
`+=` or `-=` for a delta. Confirm which axis each dimension represents in
the selected profile before entering values.

The editor checks the descriptor, protected code and related structures
on a staged copy. Return to an unfinished draft with **К черновику карты**.
Resolve validation errors before applying it. Declining to discard the
draft preserves your input.

## Look up one byte

On **Правка по адресу** enter a hexadecimal file offset. Leave **Замена**
(Replacement) empty and choose **Проверить адрес…**. You can inspect an
offset even without an editable profile.

```sh
uv run opencalib raw I444GI04.bin 0x8951E
uv run opencalib raw I303CE05.bin 0x68FCE
```

The first address belongs to a diagnostic monitor table. The second belongs
to a cell in map `0x68FCC` and an X-axis node in `0x68FF5`. Direct byte
replacement is blocked in both examples. Absence of a known assignment
does not establish that a byte is safe to change.

The GUI restricts direct editing to listed expert groups. Changing the
offset clears the proposed replacement. The CLI accepts decimal numbers
or hexadecimal values with `0x`. A replacement needs both `--expect` and
`--force`, even with `--dry-run`. On a profile with an accessible group,
the CLI can also target offsets outside that group. An unexpected original
byte, a protected field or a read-only profile blocks the edit.

## Presets, monitors and identity data

- **Функции** (Presets) compares all expected bytes before applying a set.
  Use **Расхождения** (Mismatches) to see why a set was refused.
- **Мониторы ошибок** (Diagnostic monitors) lists monitor classes. One entry
  can cover several codes. Run `uv run opencalib dtc firmware.bin --only-off`
  to list inactive entries. Re-enabling with a suggested class cannot recover
  an erased original value. Compare against a known original.
- The `passport` command reads supported EEPROM identity records. Treat
  the output as private. When using a donor file, keep both input files
  separate from the output.

## Preview, save and verify

On **Сводка**, choose **Проверить изменения при сохранении…**. Check the
number of changed bytes, checksum fields, unassigned ranges and the maps
available after reopening. A preview does not modify the draft or history.
A blocked save explains what prevented it.

Choose **Сохранить как…** (Save as) and select a distinct path. The editor
checks that the source has not changed on disk, writes the copy, reopens it
and checks the saved bytes and checksum. On **Изменения**, copy the SHA-256
of the last opened or saved file. Verify it against the exact file you intend
to hand over. Unsaved changes do not affect that digest.

For command-line edits, `fix`, `set`, `disable`, `dtc`, `raw`, `map` and
`passport` accept `--dry-run`. To inspect the effect of a checksum repair
and then explicitly request a separate copy on a supported profile, run the following commands.

```sh
uv run opencalib fix firmware.bin --dry-run
uv run opencalib fix firmware.bin -o copy.bin
```

**Running `fix` without either option replaces the input file.** When
specifying an output file, avoid symbolic links or hard links to the input.
The editor checks these aliases and refuses to use them as separate copies.
