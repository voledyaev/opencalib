import os

import pytest
from _images import STOCK

from opencalib import core
from opencalib import fan_scenario as fan


@pytest.fixture
def fw():
    if not os.path.exists(STOCK):
        pytest.skip("нет заводского I444GI04")
    return core.Firmware.load(STOCK)


def test_plan_matches_manual_and_counts_saved_bytes(fw):
    original = bytes(fw.data)
    plan = fan.preview(fw, [None, 103], original)
    assert (plan.parameter_bytes, plan.checksum_bytes, plan.total_from_original) == (1, 2, 3)
    assert "отключение 96 °C, включение 101 °C" in plan.summary
    assert "отключение 99 °C, включение 104 °C" in plan.summary
    assert fw.data == original and not fw.log
    manual = fw.copy()
    manual.set_param(fan.KEY, [None, 103])
    assert plan.apply(fw)
    assert fw.data == manual.data and fw.log == manual.log
    assert fw.prepare_save()[0].data == manual.prepare_save()[0].data


def test_reject_old_plan_and_other_image(fw):
    original = bytes(fw.data)
    plan = fan.preview(fw, [99, 103], original)
    with pytest.raises(ValueError, match="изменился"):
        plan.apply(fw.copy())
    fw.set_param("Ind_FuelOff", [6501, None])
    snapshot, history = bytes(fw.data), list(fw.log)
    with pytest.raises(ValueError, match="изменился"):
        plan.apply(fw)
    assert fw.data == snapshot and fw.log == history
    fresh = fan.preview(fw, [99, 103], original)
    assert fresh.total_from_original > fresh.parameter_bytes + fresh.checksum_bytes


def test_plan_inputs_and_profile(fw):
    before = bytes(fw.data)
    for values in ([103, None], [None, 300], [100]):
        with pytest.raises(ValueError):
            fan.preview(fw, values)
    assert not fan.preview(fw, [98, None]).apply(fw)
    assert fw.data == before and not fw.log
    fw.data[0x1000] ^= 1
    with pytest.raises(ValueError, match="проверенный код"):
        fan.preview(fw, [99, 103])


@pytest.mark.parametrize("confirm", [True, False])
def test_dialog_confirmation(fw, monkeypatch, confirm):
    class Value:
        def __init__(self, value):
            self.value = value

        def get(self):
            return self.value

    dialog = object.__new__(fan.FanScenarioDialog)
    dialog.firmware = fw
    dialog.original = bytes(fw.data)
    dialog.param = fw.read_param(fan.KEY)[0]
    dialog.rows = [(Value(False), Value("unused")), (Value(True), Value("103"))]

    def answer(title, summary, **options):
        assert "102 → 103" in summary and fw.data == dialog.original
        return confirm

    monkeypatch.setattr(fan.messagebox, "askokcancel", answer)
    assert dialog.validate() == confirm
    assert fw.read_param(fan.KEY)[1] == [98, 103 if confirm else 102]
