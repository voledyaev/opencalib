"""Partial stock coverage must neither hide evidence nor authorize other sets."""

from types import SimpleNamespace

from opencalib import cli, core, markup


def test_partial_description_exposes_scope():
    entry = {"trust": {"partial": True, "checked": False,
                       "against": "synthetic.bin", "markup": "2/2", "checksum": "ok"}}
    assert "ЧАСТИЧНО СВЕРЕНО" in markup.trust_description(entry)
    assert "каждого набора и параметра" in cli._fmt_trust(entry)


def test_identification_accepts_exact_known_nonstandard_ids_and_deduplicates():
    assert markup.get("B1C02Q05")
    assert markup.identify(b"\x00B1C02Q05\x00B1C02Q05\x00") == ["B1C02Q05"]
    assert markup.identify(b"\x00B1C02Q06\x00") == []


def test_disable_uses_selected_function_trust(monkeypatch, capsys):
    class Firmware:
        sw_id = "SYNTHETIC"

        def plan(self, function):
            raise KeyError("reached planner")

    monkeypatch.setattr(core.Firmware, "load", lambda _: Firmware())
    monkeypatch.setattr(markup, "get", lambda _: {
        "trust": {"checked": False, "partial": True},
        "functions": {"dk2": {"trust": "checked"}, "dk1": {"trust": "unverified"}},
    })
    args = SimpleNamespace(file="synthetic.bin", function="dk2", force=False)
    assert cli.cmd_disable(args) == 1
    assert "reached planner" in capsys.readouterr().out
    args.function = "dk1"
    assert cli.cmd_disable(args) == 2
    assert "--force" in capsys.readouterr().out
