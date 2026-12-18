# Reproducing firmware analysis

**English** · [Русский](REVERSE.ru.md) · [User guide](GUIDE.md) · [Reference image](I444GI04.md)

Use this guide to check a definition against a known image and trace the
evidence supporting it. Start with the exact bytes. Files with the same
software ID can have different tables, code or identity records.

## Checks that need no disassembler

Use a local copy of the [reference files](../images/). From the repository
root, with the development environment installed, run the checks relevant to
the files you have.

```sh
uv run opencalib info images/stock_public/I444GI04.bin
uv run python tools/verify_checksum.py images/stock_public images/stock_public/official_checksums.csv
uv run python tools/verify_markup.py images/stock_public
uv run python tools/audit_m74_product.py
uv run pytest -rs
```

- **Identity.** Check size and SHA-256 against the inventory. Keep separate
  rows for different digests under the same software ID. Treat a partial
  capture or a different bank layout as a separate case.
- **Checksum.** Compare the stored bytes, the calculated value and the
  published table independently. A discrepancy in one of the three says
  nothing by itself about which is wrong. See [Checksums](CHECKSUM.md).
- **Definitions.** The markup verifier checks expected bytes. Its optional
  `--json` argument writes a report. Use `--merge` only when deliberately
  updating the source definitions in a reviewable working tree.
- **Availability.** The [M74 product audit](../tools/audit_m74_product.py)
  counts files, parameters, tables, valid structures and edits allowed under
  the default confidence policy. These are different measurements. Compare
  them with [the product baseline](PRODUCT.md).
- **Regression checks.** Inspect the skip reasons. A missing stock image
  prevents the corresponding comparison. The reference build test
  `test_dk2_matches_production_build` also needs a local production image.

## Recreate the I444GI04 analysis project

The reference setup used Ghidra 12.1.2 on Apple Silicon macOS with the
[third-party C166 extension](https://github.com/keyhana/c166-ghidra-module)
v1.2.0. The extension is distributed separately under its own license.
The steps here describe that environment. Other versions may decode
instructions or model flags differently.

Set `GH` to the Ghidra installation root containing `support/`. Use a dedicated
installation for the patched processor model. Unpack the extension into
`$GH/Ghidra/Extensions/c166-ghidra-module`. If the headless loader reports
`Unsupported language: C166:LE:16:default`, check extension discovery before
interpreting any analysis output.

### Processor model

Apply these patches in order to a fresh copy of the extension, then compile
the language definitions.

```sh
module="$GH/Ghidra/Extensions/c166-ghidra-module"
patch -p1 -d "$module" < tools/ghidra/c166-module.patch
patch -p1 -d "$module" < tools/ghidra/c166-bitmove.patch
patch -p1 -d "$module" < tools/ghidra/c166-move-psw.patch
patch -p1 -d "$module" < tools/ghidra/c166-bfldl.patch
"$GH/support/sleigh" -a "$module/data/languages"
```

| Change | Why it matters | Check |
|---|---|---|
| Register declarations and jump decoding | A missing CP register prevents loading. The prediction bit changes which JMPA variants are recognized. | Confirm import and inspect code coverage. |
| BMOV and BMOVN | The source bit determines N and Z. Using the previous destination bit can reverse a branch. | `ProbeBitMove.java` |
| MOV, MOVB and PSW aliases | Preserving C and V and sharing PSW storage with bit instructions affects subsequent arithmetic and branches. | `ProbeMoveFlags.java` |
| BFLDL | Low-byte updates must preserve the other byte and the unselected bits. | `ProbeBitFieldLow.java` |

Start a fresh headless process after recompiling. For instruction probes use
`-readOnly -noanalysis -postScript` followed by the appropriate script.
The move/flags probe improved from 8 to 42 passing cases out of 42 in the
recorded experiment. That result only covers those cases.

### Import and establish entry points

The following example uses the local factory image. Keep the Ghidra project
outside the tracked source files. Pick a fresh project name if this image
has already been imported.

```sh
mkdir -p ghidra_proj
"$GH/support/analyzeHeadless" ghidra_proj m74 \
  -import images/stock_public/I444GI04.bin \
  -processor "C166:LE:16:default" -loader BinaryLoader \
  -loader-baseAddr 0xC00000 -noanalysis

"$GH/support/analyzeHeadless" ghidra_proj m74 -process I444GI04.bin \
  -scriptPath tools/ghidra -preScript BootstrapC166.java \
  -analysisTimeoutPerFile 3000
```

The `JMPS` vectors target segment `0xC0` on this image. The bootstrap script
decodes 128 vectors and follows the secondary table at `0xC02000`. A script
that assumes a zero-based vector table misses these entry points. Establish
the correct load address separately for each family.

Ghidra can display a data reference as a 16-bit offset while the CPU selects
a different page at runtime. Recover the active DPP values and inspect page
overrides before converting the reference into a file offset. See
[I444GI04 addressing](I444GI04.md) for this image.

### Collect evidence

Run the relevant scripts in [tools/ghidra](../tools/ghidra/) using
`-postScript`. Keep scratch output separate from the archived reports.

| Question | Tools or evidence |
|---|---|
| How much code did the entry points reach? | `Coverage.java`, then `FillGaps.java` and a second coverage pass |
| Which page is selected at the access? | `FindDPPInit.java`, `DppProbe.java`, `AnalyzeAddressing.java` |
| Does the code load a value or pass a pointer? | `ResolveCalib.java`, `E2CalibXrefs.java` |
| Do related maps share actual bytes? | Compare descriptor, axis and cell ranges in the [catalogs](../data/maps/). Check each affected table against the staged image. |
| Is the field editable? | Check expected bytes, guarded code, units, confidence and the save profile in the [editor](../src/opencalib/). |

Missing direct references are inconclusive. For example, the I444GI04
background checksum pass only became visible after filling gaps in coverage.
Tables reached through descriptors can be consumed without a direct reference
to the data address. A successful probe with synthetic RAM establishes a code
path under the supplied inputs. It cannot establish whether the ECU enters
that path on a particular vehicle.

## Research records by family

The [analysis notes](re/) and [experiment reports](../data/re/) use English
by default. Each report links to a Russian copy beside it. The [ST10 and
Bosch 797 experiment log](EXPERIMENTS.md) preserves the original sequence
of probes and their scope. Use the linked evidence for exact addresses,
image IDs, model assumptions and open cases.

### Production M74 and I444GI04

- **RPM and cooling.** Compare the [parameter roles](re/misfire_params.md),
  [RPM selector](re/m74_rpm_selector.md) and [fan channels](re/m74_fan_channels.md).
  A threshold, an enabling condition and a correction can all affect the
  observed switching point. A shared label does not imply the same role
  across software versions.
- **Maps.** The [interpolator call inventory](re/i444gi04_interpolator_calls.md),
  [four grids](re/i444gi04_four_grids.md) and [signed curves](re/i444gi04_signed_curves.md)
  tie data to callers. Read the [grid roles](re/m74_grid_roles.md) before
  assigning units. Descriptor shape alone cannot establish a physical scale.
- **Monitor classes and presets.** Read the [monitor layout](re/monitors.md)
  alongside the [front sensor](re/dk1.md), [rear sensor](re/dk2.md) and
  [auxiliary fields](re/adsorber_raw.md) studies. Matching a preset's expected
  bytes and identifying the full effect of every replacement are separate checks.

### I414DA01 preproduction M74

This exact-hash profile is read-only. Follow the [factory grids](re/m74_prototype_grids.md),
[temperature state](re/i414_axis_state.md), [two pedal channels](re/i414_adc_faults.md)
and [RPM limits](re/i414_rpm.md). The [E00D24 window analysis](re/i414_d24_windows.md)
keeps an unidentified downstream consumer explicit. A recovered axis or
interpolation result alone does not justify an editable field.

### ST10 and M73

- [Family identification](re/m74k_m73.md) distinguishes M74K and the Itelma
  M73 lineage from the Bosch M73 images. Use the image's own code layout.
- Read [M74K parameter roles](re/m74k_params.md), [permission conditions](re/m74k_permission.md)
  and the [composed execution follow-up](re/m74k_dk1_followup.md) together.
  The latter depends on the processor model and flag behavior above.
- The [M73 event sources](../data/re/m73_327_event_sources/) and
  [downstream paths](../data/re/m73_327_downstream/) separate the generation
  of events from their handling.
- The [Bosch CRC](../data/re/m73_bosch_checksum/) and
  [map selection](../data/re/m73_bosch_map_gate/) studies support checking
  the application image and displaying tables. Saving these images is blocked.

### 797+ profiles and B120EQ16

Check the [inventory](../data/re/797_inventory/), [profile groups](../data/re/797_groups/)
and [native checksum comparisons](../data/re/797_checksum_native/) first.
The scalar and grid studies distinguish signedness, selector state and array
geometry from the still uncertain physical units.

For diagnostic state, trace one record through the [class rules](../data/re/797_rules/),
[record creation](../data/re/797_create/), [update](../data/re/797_update/),
[full cache](../data/re/797_fullcache/) and [deactivation](../data/re/797_deactivate/).
A class change affects which paths are eligible. It does not by itself prove
that an existing record disappears. The [counter sources](../data/re/797_hold_sources/)
and [callback](../data/re/797_callback/) results describe additional conditions.
The [extended experiment log](EXPERIMENTS.md) contains the original probe
sequence and case counts.

## Before promoting a definition

Record the image hash and size, addresses, encoding, original bytes, caller
and any conditions needed to reach the field. Include a negative example
such as a changed descriptor or conflicting shared axis. Rebuild the affected
catalog and compare it with the source data. Confirm that read-only profiles
remain read-only and that the editor does not change the input on refusal.
Do not publish firmware files, vehicle identifiers or private source paths.
