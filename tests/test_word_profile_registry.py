"""Every curated identity must bind its own measured code and table profile."""
from pathlib import Path

import pytest

from opencalib import checksum, checksum_b120, core, markup
from _images import DIR

MISMATCH = {"B174DR03", "B173CR03", "B114ER17", "B126ES01", "B103CU03",
            "B120ER17", "B133ER17", "B121ER17"}


@pytest.mark.parametrize("software", sorted(checksum_b120.PROFILES))
def test_all_canonical_word_profiles_bind_verify_and_normalize(software):
    path = Path(DIR) / "stock_public_797" / (software + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + software)
    data = path.read_bytes()
    fw = core.Firmware(data)
    assert fw.sw_id == software
    assert fw.verify_checksum() is (software not in MISMATCH)
    fw.fix_checksum()
    assert fw.verify_checksum()
    fields = set(checksum.BlockParams.pos)
    assert all(a == b or i in fields for i, (a, b) in enumerate(zip(data, fw.data)))
    assert path.read_bytes() == data


@pytest.mark.parametrize("software", ["B119DR02", "B119DQ01", "B109DR02"])
def test_measured_wrong_stock_contract_blocks_only_affected_recipe(software):
    path = Path(DIR) / "stock_public_797" / (software + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + software)
    fw = core.Firmware.load(str(path))
    before = bytes(fw.data)
    with pytest.raises(KeyError, match="B9A31"):
        fw.plan("adsorber")
    assert bytes(fw.data) == before and not fw.log
    assert fw.plan("dk2") and not fw.check(fw.plan("dk2"))


@pytest.mark.parametrize(("alias", "canonical"), [("22XC052S", "B122HR01"), ("33XCO305", "B120ER17")])
def test_alias_names_do_not_create_another_firmware_identity(alias, canonical):
    assert markup.get(alias)["alias_of"] == canonical
    assert markup.get(alias)["unsupported"]
    path = Path(DIR) / "stock_public_797" / (alias + ".bin")
    if not path.exists():
        pytest.skip("нет архивного alias " + alias)
    assert core.Firmware.load(str(path)).sw_id == canonical


def test_registry_scope_is_explicit():
    assert len(checksum_b120.PROFILES) == 42
    assert not MISMATCH - checksum_b120.PROFILES.keys()
    assert not {"22XC052S", "33XCO305", "B1C02Q05", "B174DR04"} & checksum_b120.PROFILES.keys()
