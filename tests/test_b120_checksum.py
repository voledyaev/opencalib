"""Block checksum integration, normalization and strict profile rejection."""
from pathlib import Path
import struct

import pytest

from opencalib import checksum, checksum_b120 as b120, core, markup
from _images import DIR


@pytest.fixture(scope="module")
def stock():
    path = Path(DIR) / "stock_public_797/B120EQ16.bin"
    if not path.exists():
        pytest.skip("нет заводского образа B120EQ16")
    return path.read_bytes()


def test_stock_block_profile(stock):
    p = checksum.find_params(stock)
    assert isinstance(p, checksum.BlockParams)
    assert len(p.pos) == 48 * 8
    assert checksum.verify(stock, p)
    assert checksum.expected(stock, p) == checksum.stored(stock, p)
    assert b120.repair(stock) == stock


def test_every_block_repair_has_independent_expected_delta(stock):
    changed = bytearray(stock)
    expected = []
    for r in b120.params(stock).records:
        # Same low-byte delta in all 48 blocks. This deliberately leaves the
        # code anchors and descriptor bounds intact, including self-block 41.
        address = r.start + 0x100
        old = changed[address]
        changed[address] ^= 1
        expected.append(r.stored + changed[address] - old)
    repaired = b120.repair(changed)
    fields = set(checksum.BlockParams.pos)
    assert not b120.verify(repaired)
    for r, value in zip(b120.params(repaired).records, expected):
        assert r.stored == value & 0xFFFFFFFF
        assert r.inverse == r.stored ^ 0xFFFFFFFF
    assert all(a == b or i in fields for i, (a, b) in enumerate(zip(changed, repaired)))


def test_corrupt_pairs_normalize_self_containing_block(stock):
    changed = bytearray(stock)
    for r in b120.params(stock).records:
        struct.pack_into("<II", changed, r.offset + 8, 0x12345678, 0)
    assert b120.repair(changed) == stock


@pytest.mark.parametrize("address", [0x958F0, 0x9594A, 0x954B4, 0x95554,
                                     0xB7800, 0xB8337, 0x1E0])
def test_profile_change_refuses_save_without_mutating_or_creating_file(stock, address, tmp_path):
    fw = core.Firmware(stock)
    assert fw.verify_checksum()  # Populate cache before an invalid raw edit.
    if address == 0x1E0:
        fw.data[address:address + 4] = bytes(4)
    else:
        fw.data[address] ^= 1
    before = bytes(fw.data)
    log = list(fw.log)
    path = tmp_path / "must-not-exist.bin"
    with pytest.raises(checksum.UnsupportedECU):
        fw.save(str(path))
    assert bytes(fw.data) == before and fw.log == log and not path.exists()


@pytest.mark.parametrize("function", ["dk1", "dk2", "misfire", "adsorber"])
def test_recipe_byte_pipeline_and_block_checksum_roundtrip(stock, function, tmp_path):
    fw = core.Firmware(stock)
    edits = fw.plan(function)
    fw.apply(edits)
    edited = bytes(fw.data)
    path = tmp_path / (function + ".bin")
    result = fw.save(str(path))
    assert "48 блоков" in result["checksum"]
    reopened = core.Firmware.load(str(path))
    assert reopened.verify_checksum()
    fields = set(checksum.BlockParams.pos)
    assert all(a == b or i in fields for i, (a, b) in enumerate(zip(edited, reopened.data)))
    assert all(reopened.data[e.addr] == e.value for e in edits)


def test_other_797_remains_unsupported(tmp_path):
    path = Path(DIR) / "stock_public_797/B103EQ09.bin"
    if not path.exists():
        pytest.skip("нет заводского образа B103EQ09")
    fw = core.Firmware.load(str(path))
    output = tmp_path / "unsupported.bin"
    with pytest.raises(checksum.UnsupportedECU):
        fw.save(str(output))
    assert not output.exists()


@pytest.mark.parametrize("software", ["B120ER16", "B120ER19", "B122HR01", "B126ER02"])
def test_additional_native_audited_profiles_roundtrip(software, tmp_path):
    path = Path(DIR) / "stock_public_797" / (software + ".bin")
    if not path.exists():
        pytest.skip("нет заводского образа " + software)
    stock = path.read_bytes()
    profile = checksum.find_params(stock)
    assert profile.software == software and checksum.verify(stock, profile)
    assert b120.repair(stock) == stock
    for function in markup.functions(software):
        fw = core.Firmware(stock)
        fw.apply(fw.plan(function))
        edited = bytes(fw.data)
        output = tmp_path / (function + ".bin")
        result = fw.save(str(output))
        assert "48 блоков" in result["checksum"]
        reopened = core.Firmware.load(str(output))
        assert reopened.verify_checksum()
        assert all(a == b or i in set(profile.pos)
                   for i, (a, b) in enumerate(zip(edited, reopened.data)))


def test_cached_identity_change_rejected_even_between_identical_algorithms(stock):
    fw = core.Firmware(stock)
    fw.verify_checksum()
    fw.data[0xB8337:0xB833F] = b"B120ER16"
    before = bytes(fw.data)
    with pytest.raises(checksum.UnsupportedECU, match="сменился"):
        fw.fix_checksum()
    assert bytes(fw.data) == before


def test_b126es01_mismatch_is_explicit_and_only_mathematical_repair_is_claimed():
    path = Path(DIR) / "stock_public_797/B126ES01.bin"
    if not path.exists():
        pytest.skip("нет заводского образа B126ES01")
    original = path.read_bytes()
    fw = core.Firmware(original)
    assert not fw.verify_checksum()
    assert markup.get("B126ES01")["trust"]["checksum"] == "mismatch"
    assert not markup.get("B126ES01")["trust"]["checked"]
    fw.fix_checksum()
    assert fw.verify_checksum()
    assert path.read_bytes() == original


def test_b120_raw_scalars_do_not_apply_unproven_temperature_conversion(stock):
    fw = core.Firmware(stock)
    fan, values = fw.read_param("Ind_Vent")
    assert values == [189, 195, 223, 224]
    assert fan.raw_units and fan.safe is None
    assert fan.unit == "ед. кода"
    fw.set_param("Ind_Vent", [190, 196, 224, 225])
    assert [fw.data[s.addr] for s in fan.slots] == [190, 196, 224, 225]
    assert fw.read_param("Ind_Vent")[1] == [190, 196, 224, 225]
    fw.fix_checksum()
    assert fw.verify_checksum()


def test_raw_hysteresis_bad_second_pair_rejects_entire_write(stock):
    fw = core.Firmware(stock)
    before = bytes(fw.data)
    with pytest.raises(ValueError, match="не должен быть выше"):
        fw.set_param("Ind_Vent", [190, 196, 225, 224])
    assert bytes(fw.data) == before and not fw.log
    # Mode thresholds are selected alternatives, not a hysteresis pair.
    fw.set_param("Ind_FuelOff", [25000, 24000])
    assert fw.read_param("Ind_FuelOff")[1] == [25000, 24000]
