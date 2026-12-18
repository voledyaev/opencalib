"""Application CRC can be checked without implying a supported save workflow."""
from pathlib import Path

import pytest

from opencalib import checksum, cli, core, markup
from _images import C166_DIR


@pytest.fixture
def data():
    path = Path(C166_DIR) / "I373DB04.bin"
    if not path.exists():
        pytest.skip("нет заводского образа I373DB04")
    return path.read_bytes()


def test_application_crc_adapter_is_explicitly_readonly(data, tmp_path, capsys):
    fw = core.Firmware(data)
    p = fw._csum_params()
    assert isinstance(p, checksum.ReadOnlyCRCParams)
    assert p.software == fw.sw_id == "I373DB04"
    assert markup.get(fw.sw_id) is None
    assert fw.verify_checksum()
    assert checksum.expected(data, p) == checksum.stored(data, p)
    path = tmp_path / "input.bin"
    path.write_bytes(data)
    assert cli.main(["info", str(path)]) == 0
    info = capsys.readouterr().out
    assert "только проверка" in info
    assert f"Заводских таблиц: {len(core.Firmware(data).map_catalog().maps)}. Только просмотр" in info
    assert cli.main(["check", str(path)]) == 0
    assert "CRC32 приложения СОВПАДАЕТ" in capsys.readouterr().out


def test_readonly_save_refuses_before_image_log_or_destination_changes(data, tmp_path):
    fw = core.Firmware(data)
    p = fw._csum_params()
    fw.data[p.field] ^= 1
    assert not fw.verify_checksum()
    before = bytes(fw.data)
    output = tmp_path / "existing.bin"
    output.write_bytes(b"sentinel")
    with pytest.raises(checksum.UnsupportedECU, match="только проверка"):
        fw.save(str(output))
    assert bytes(fw.data) == before and not fw.log
    assert output.read_bytes() == b"sentinel"


def test_crc_identity_prevents_binding_a_foreign_markup_id(data):
    fw = core.Firmware(data)
    # This is outside the protected code prefix/table/CRC section. It must not
    # cause the M74 calibration catalogue to be selected for an M73 image.
    fw.data[0x78000:0x78008] = b"I444GI04"
    assert fw.candidates() == ["I444GI04"]
    assert fw.sw_id == "I373DB04"
    assert fw.available() == {}
    catalogue = fw.map_catalog()
    assert catalogue.sw_id == "I373DB04" and catalogue.maps
    assert all(m.read_only for m in catalogue.maps)
    assert all(any("эталоном" in problem for problem in fw.map_problems(m))
               for m in catalogue.maps)
