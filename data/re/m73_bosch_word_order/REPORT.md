# M73 Bosch — difference sign and cell order

English · [Русский](REPORT.ru.md)

Checks covered 732 tables in 30 factory images, one descriptor for every shape found per image.
Together these comprise 27 shapes and 8263 interpolator calls. Image selection uses the full
SHA-256. Variants sharing an ID are checked separately. [controls.json](controls.json) records
actual call addresses, indices, descriptors, array addresses, shapes, passed check counts and
decoder and script fingerprints.

The native initializer sets the pointer table base. In emulator memory, the probe substitutes
words in the values array and packed indices in the axis cache. The native table number load,
dispatcher and interpolator then run. A software return stack transfers control at CALLS/RETS.
Computing the cache from physical signals lies outside this check.

Each trial checks four nodes including the last and an asymmetric pair. Control words in the
array differ even when the original table is constant. In two dimensions the native X,Y cell is
read from a 16-bit word array at index `Y * nX + X`. In the editor, native Y maps to rows and
native X to columns. Native 16×8 therefore displays 8 rows of 16 cells.

The following values are checked separately along each axis. Fractions are in units of 1/256.
The other columns contain hexadecimal words.

| Left word | Right word | Fraction | Result |
|---:|---:|---:|---:|
| 7FF0 | 8010 | 128 | 8000 |
| FFF0 | 0010 | 128 | 0000 |
| 0000 | 8000 | 128 | C000 |
| 8000 | 0000 | 128 | 4000 |
| 1000 | 0FFF | 1 | 0FFF |

The results match adding to the left word a signed 16-bit difference multiplied by the fraction
and arithmetically shifted right by 8 bits. Pair direction is especially important for
difference `0x8000`. A decrease of one at fraction 1 rounds down. The editor displays the
original 16-bit cell words. This arithmetic alone cannot identify the physical sign or unit of
the parameter.

```sh
uv run python tools/verify_m73_bosch_word_order.py --headless PATH/TO/analyzeHeadless --out data/re/m73_bosch_word_order/controls.json
```
