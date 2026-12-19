# OpenCalib

**English** · [Русский](README.ru.md)

OpenCalib is an offline editor for **VAZ engine control unit firmware**. Identify
a firmware version, check its checksum, compare two images and preview the changes
a saved copy will contain. The desktop app and command-line tools currently use
Russian labels and messages.

[User guide](docs/GUIDE.md) · [ECU support](docs/GUIDE.md#ecu-support) · [Manual and guided editing](docs/SCENARIOS.md)

## Run from source

Install [uv](https://docs.astral.sh/uv/). OpenCalib requires Python 3.9 or
newer. The desktop app also needs Tk, which some Linux distributions package
separately.

```sh
git clone https://github.com/voledyaev/opencalib.git
cd opencalib
uv sync --locked
uv run opencalib-gui
```

**No firmware file yet?** Run `uv run opencalib db` to browse ECU profiles and
see which entries have been checked against factory images. The repository
includes [sample inventories](images/). Bring your own `.bin` file to inspect
or edit. Reading from or writing to the ECU requires a separate tool.

## Inspect a file first

1. Choose **Открыть прошивку…** (Open firmware). The **Сводка** (Summary) tab
   shows the software ID, checksum status and actions available for this image.
2. Have an original to compare against? Choose **Сравнить с файлом…** (Compare
   with file). The report separates known parameters and maps from byte changes
   that have no known assignment.
3. Choose **Проверить изменения при сохранении…** (Preview save). Checksum
   recalculation alone can change a file. Review the differences before
   choosing **Сохранить как…** (Save as) to write a separate copy.

The following commands only read files. Replace the example paths with yours.

```sh
uv run opencalib info firmware.bin
uv run opencalib compare original.bin firmware.bin
uv run opencalib get firmware.bin
```

## What can I edit?

The exact software version determines which checks, parameters and maps are
available. Coverage varies across M74, M74K, M73 and the 797+ profiles. Some
images are read-only.

- **Manual editing** lets you select a parameter, find a map by name or offset
  and see which other fields share its bytes.
- **Guided editing** walks you through a specific task. For example, on a
  supported I444GI04 image the fan wizard reviews both first-stage thresholds
  together. You supply the values.

Check the [confidence labels](docs/GUIDE.md#confidence-labels) before editing.
Matching the bytes of a factory image alone cannot establish what a parameter
does on a running engine.

**CLI caution.** Running `fix` without `-o` or `--dry-run` replaces the input
file. Use `--dry-run` to preview the result or `-o copy.bin` to save a copy.

## For developers

[Product scope](docs/PRODUCT.md) · [Firmware analysis](docs/REVERSE.md) · [Checksums](docs/CHECKSUM.md)

Use Python 3.10 or newer for tests. Run `uv run pytest -rs` to see test results
and the reasons for skipped tests.
Some tests require locally supplied firmware images. In a checkout without
images the checksum table comparison is skipped. With M74 files present,
that comparison requires at least 100 matching file IDs to check coverage.

## License

OpenCalib's original code and documentation are available under the
[MIT License](LICENSE). Third-party materials retain their own terms.
The license does not cover ECU firmware supplied by users.
