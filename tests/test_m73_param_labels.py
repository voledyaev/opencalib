"""M73 scalar semantics must not inherit the M74 two-subsystem explanation."""
import pytest

from opencalib import markup, params


@pytest.mark.parametrize("sw", [p + "303" + s for p in "IA" for s in ("CD04", "CE05", "CF06")])
def test_m73_scalar_labels_describe_measured_gates(sw):
    cutoff = params.find(sw, "Ind_FuelOff")
    assert [slot.label for slot in cutoff.slots] == ["верхний порог", "нижний порог"]
    assert "одного флага" in cutoff.note
    assert "не подтверждены" in cutoff.note
    fan = params.find(sw, "Ind_Vent")
    assert "коррекции 0 или 2" in fan.note
    assert "выход на реле не проверен" in fan.note
    assert cutoff.trust == fan.trust == "unverified"
    assert markup.functions(sw)["dk1"]["trust"] == "checked"
    assert "Полное отключение" in markup.functions(sw)["dk1"]["note"]
    assert "стабильных" in markup.functions(sw)["dk1"]["note"]
    assert "0x85FBC" in markup.functions(sw)["adsorber"]["note"]


def test_b120_has_no_inherited_m74_scalar_claims():
    for param in params.for_ecu("B120EQ16"):
        assert "не установлены" in param.note
        assert param.raw_units and param.safe is None
        assert param.unit == "ед. кода"
    assert [slot.label for slot in params.find("B120EQ16", "Ind_FuelOff").slots] == ["режим 0", "режим 1"]
