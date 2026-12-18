# M73 per-field trust

English · [Русский](REPORT.ru.md)

Verification records `verified.coverage` by source address field.
Each entry carries `ok/bad/oob/complete` and a reason for incomplete
coverage where applicable. Missing values, incomplete pairs, negative
or out-of-bounds addresses, noncontiguous u16 addresses and incomplete
float64 values preclude `complete=true`. Every field also requires a
matching checksum to qualify for `checked`.

`build_db` evaluates each function and parameter separately. Overall
`checked` requires evidence for every function and scalar present. Partial
coverage yields `scope=field_coverage`, `checked_fields` and `partial=true`.
Legacy `verified` entries without coverage retain their previous behavior,
as do independently confirmed addresses on the existing allowlist.
Checked functions alone cannot confer checked status on parameters.

A read-only run on `images/stock_public_c166/{I,A}303{CD04,CE05,CF06}.bin`
found 143 matching bytes across four functions and a matching checksum in
each of six images. All 24 sets qualify for `checked`. Every scalar remains
`unverified`. All six images have `checked=false` and `partial=true`.
See `coverage.json`. Raw throttle groups with 0xFFFFFFFF placeholders
retain `unknown` trust and now carry explicit incomplete coverage.

This verifies bytes and checksums with the current algorithm. It leaves
the functional behavior of the sets and independent verification of the
checksum algorithm open. No hardware tests ran.

At the time of the audit `uv run pytest -q -rs` reported 99 passed with
no skips. Nine regression tests were added in `tests/test_markup_coverage.py`.
The source definitions, both shipped databases, `src` and the images
remained unchanged.

## Integration plan from this round

After explaining `partial` in the CLI, GUI and `describe`, the proposed
merge covered only the six M73 images.

```sh
m73_dir=$(mktemp -d)
for sw in I303CD04 I303CE05 I303CF06 A303CD04 A303CE05 A303CF06; do
  ln -s "$PWD/images/stock_public_c166/$sw.bin" "$m73_dir/$sw.bin"
done
uv run python tools/verify_markup.py "$m73_dir" --merge
uv run python tools/build_db.py
rm -r "$m73_dir"
```

Avoid merging the full collection because it updates `verified` for every
recognized file. The intended result was six additional partial records
without reducing the 53 previously checked records. M73 functions should
be `checked` and parameters should remain `unverified`. The change grants
no full-definition, `complete_recipe` or hardware verification.
