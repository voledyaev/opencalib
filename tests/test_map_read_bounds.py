"""A retained software ID does not prove that all catalogue bytes are present."""
import contextlib
import io
from pathlib import Path

import pytest

from opencalib import cli, core, maps
from _images import STOCK, C166_DIR


def stock():
    if not Path(STOCK).exists():
        pytest.skip('нет заводского образа')
    return Path(STOCK).read_bytes()


@pytest.mark.parametrize('dtype,address', [('u8', -1), ('u16', -2)])
def test_negative_axis_address_cannot_read_the_file_tail(dtype, address):
    axis = maps.Axis('x', {'addr': address, 'n': 1, 'dtype': dtype, 'stock': [0]}, False)
    with pytest.raises(ValueError, match='вне образа'):
        axis.read(b'\x12\x34')


def test_cli_retained_id_with_missing_map_bytes_refuses_without_partial_table(tmp_path, capsys):
    data = stock()
    path = tmp_path / 'truncated.bin'
    path.write_bytes(data[:data.index(b'I444GI04') + 8])
    assert core.Firmware.load(str(path)).sw_id == 'I444GI04'
    assert cli.main(['maps', str(path)]) == 1
    out = capsys.readouterr().out
    assert 'Просмотр таблиц закрыт' in out and 'вне образа' in out
    assert 'структура -- подтверждено' not in out


def test_stale_map_after_identity_loss_refuses_before_mutation():
    firmware = core.Firmware(stock())
    m = firmware.find_map('0x87226')
    firmware.data[:] = bytes(len(firmware.data))
    before, log = bytes(firmware.data), list(firmware.log)
    with pytest.raises(ValueError, match='не опознан'):
        firmware.set_map(m, {'data': {0: 1}})
    assert bytes(firmware.data) == before and firmware.log == log


def test_cli_catalogue_header_cannot_promote_checked_structure(tmp_path):
    source = Path(C166_DIR) / 'I303CE05.bin'
    if not source.exists():
        pytest.skip('нет заводского образа I303CE05')
    data = source.read_bytes()
    path = tmp_path / 'stock.bin'
    path.write_bytes(data)
    with contextlib.redirect_stdout(io.StringIO()) as output:
        assert cli.main(['maps', str(path)]) == 0
    assert 'структура -- сверено' in output.getvalue().splitlines()[0]
