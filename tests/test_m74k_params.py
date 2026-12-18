"""M74K cutoff must not inherit the M74 soft-limiter interpretation."""

from pathlib import Path
import runpy

import pytest

from opencalib import params
from _images import C166_DIR


derive = runpy.run_path(str(Path(__file__).parents[1] / "tools/derive_m74k_params.py"))["derive"]


@pytest.mark.parametrize("sw", ["I428RF09", "I429RF02"])
def test_m74k_cutoff_labels(sw):
    p = params.find(sw, "Ind_FuelOff")
    assert [s.label for s in p.slots] == ["включение отсечки", "возобновление подачи"]
    assert "регулятор" not in p.note
    assert "не подтверждён" in p.note
    assert params.find("I444GI04", "Ind_FuelOff").slots[1].label == "регулятор оборотов"


@pytest.mark.parametrize("sw", ["I428RF09", "I429RF02"])
def test_m74k_gates_match_markup_and_reject_different_clear_bit(sw):
    path = Path(C166_DIR) / (sw + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + sw)
    data = path.read_bytes()
    gates = {g["kind"]: g for g in derive(data)["gates"]}
    assert set(gates) == {"fan", "cutoff"}
    cut, fan = gates["cutoff"], gates["fan"]
    p = params.find(sw, "Ind_FuelOff")
    assert [cut["on_address"], cut["off_address"]] == [s.addr for s in p.slots]
    assert [cut["on_raw"], cut["off_raw"]] == p.read(data) == [6188, 6178]
    assert len(cut["bit_branch_candidates"]) == 4
    assert [fan["off_address"], fan["on_address"]] == [
        s.addr for s in params.find(sw, "Ind_Vent").slots
    ]
    assert [fan["off_raw"], fan["on_raw"]] == [138, 141]
    # Two nearby comparisons are not a hysteresis gate if they alter different bits.
    altered = bytearray(data)
    altered[cut["pc"] + len(bytes.fromhex(cut["bytes"])) - 1] ^= 1
    assert "cutoff" not in {g["kind"] for g in derive(altered)["gates"]}
