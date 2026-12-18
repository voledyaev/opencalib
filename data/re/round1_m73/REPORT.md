# M73 definition trust, round 1

English · [Русский](REPORT.ru.md)

Reproduce the audit with `uv run python tools/round1_m73_trust.py`.

All six I303/A303 CD04, CE05 and CF06 images matched 143/143 expected
bytes across the four proposed functions. No address lay outside the
image. Stored checksums matched the current checksum module. See
`trust.json` for SHA-256 digests and full results. The experiment did
not independently verify the checksum algorithm.

At the time of the audit, `checked=false` came from a stale
`verified.status` reporting no stock firmware for verification.
`build_db.py` derived `checked` solely from `verified.markup_full` and
`verified.checksum`. Substituting fresh evidence in memory produced
`checked=true` and checked status for all four functions on all six ECUs.
It also promoted Ind_FuelOff and Ind_Vent, although `verify_markup` had
not checked their original values. The overall flag therefore stayed
false pending separate trust accounting or evidence for those parameters.
The four functions passed a byte check only. Their complete functional
behavior remained unverified.

The proposed integration after resolving parameter trust was to create a
temporary directory with links to six files under `images/stock_public_c166/`,
namely I303CD04.bin, I303CE05.bin, I303CF06.bin, A303CD04.bin, A303CE05.bin
and A303CF06.bin. Run `uv run python tools/verify_markup.py DIRECTORY --merge`
and then `uv run python tools/build_db.py`. Avoid merging the full collection
because this updates `verified` for every recognized file in that directory.
This round left the source and both shipped database copies unchanged.

Raw groups Index_DZ/Index_ADC_DZ contain placeholder pointers 0xFFFFFFFF
and lack applicable original values. At this stage `verify_markup` skipped
them due to an incomplete u16 address pair and a short float64. The
143 bytes exclude them. `build_db` keeps raw `trust=unknown`. Even if
the overall flag changes, these addresses still lack verification.

## Work remaining at the end of the round

Reaching M74 feature parity required separate trust for the checked edit
sets and unchecked parameters. For DK1, identify the consumer of FDBA.9 on
CD04, FDBA.11 on CE05 and FDBC.11 on CF06. Check where the flag is read
and how it affects permission or state, including alternative branches.
The `m73_consumers` probe executes interpolation and the immediate threshold
logic with injected inputs. It does not exercise the full set. The remaining
point 2560 and replacement of 1200 with 176 still lack an explanation as
a valid disabling mechanism. Resolve both before independently verifying
the effect. I303 cutoff and fan addresses and scales also require their own
analysis. M74/M74K roles cannot be assumed.

This round focused on a reproducible trust check. It added no downstream
experiment, established neither hardware effect nor input reachability,
and left all images unchanged.
