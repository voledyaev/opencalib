"""Table data can also be the live axis of another calibration consumer."""
from pathlib import Path

import pytest

from opencalib import core
from _images import C166_DIR

SOFTWARE = [p + '303' + s for p in 'IA' for s in ('CD04', 'CE05', 'CF06')]


@pytest.fixture(params=SOFTWARE)
def firmware(request):
    path = Path(C166_DIR) / (request.param + '.bin')
    if not path.exists():
        pytest.skip('нет заводского образа ' + request.param)
    return core.Firmware.load(str(path))


@pytest.mark.parametrize('data_key,axis_key,value', [('0x68FCC', '0x68FF5', 65535),
                                                    ('0x68FF5', '0x68FCC', 255)])
def test_value_edit_cannot_destroy_the_inverse_lookup_axis(firmware, data_key, axis_key, value):
    data_map, inverse = firmware.find_map(data_key), firmware.find_map(axis_key)
    assert data_map.data == inverse.x.addr
    assert not firmware.map_problems(data_map) and not firmware.map_problems(inverse)
    before, log = bytes(firmware.data), list(firmware.log)
    with pytest.raises(ValueError, match='связанная карта ' + axis_key):
        firmware.set_map(data_map, {'data': {0: value}})
    assert bytes(firmware.data) == before and firmware.log == log
    assert not firmware.map_problems(inverse)


def test_ordered_inverse_lookup_change_remains_editable(firmware, tmp_path):
    data_map = firmware.find_map('0x68FCC')
    inverse = firmware.find_map('0x68FF5')
    old = data_map.read(firmware.data)[1]
    firmware.set_map(data_map, {'data': {1: old + 1}})
    assert inverse.x.read(firmware.data)[1] == old + 1
    assert not firmware.map_problems(data_map) and not firmware.map_problems(inverse)
    out = tmp_path / 'edited.bin'
    firmware.save(str(out))
    reopened = core.Firmware.load(str(out))
    assert reopened.verify_checksum()
    assert not reopened.map_problems(reopened.find_map('0x68FF5'))


def test_cli_force_cannot_bypass_another_maps_axis(tmp_path, capsys):
    from opencalib import cli
    source = Path(C166_DIR) / 'I303CE05.bin'
    if not source.exists():
        pytest.skip('нет заводского образа I303CE05')
    output = tmp_path / 'rejected.bin'
    assert cli.main(['map', str(source), '0x68FCC', '--set', '0=65535',
                     '--force', '-o', str(output)]) == 1
    assert 'связанная карта 0x68FF5' in capsys.readouterr().out
    assert not output.exists()
