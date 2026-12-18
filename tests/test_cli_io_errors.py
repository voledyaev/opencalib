"""Invalid addresses and filesystem failures produce explicit CLI errors."""
import pytest

from opencalib import cli, core


@pytest.mark.parametrize('address', ['-1', '0xFFFFFF'])
def test_raw_read_cannot_use_python_negative_index_or_oob(address, monkeypatch, capsys):
    firmware = core.Firmware(bytes(64))
    monkeypatch.setattr(firmware, 'raw_groups', lambda: {
        'test': {'title': 'test', 'values': [(0, 0)]}})
    monkeypatch.setattr(cli.core.Firmware, 'load', lambda path: firmware)
    assert cli.main(['raw', 'ignored.bin', address, '--force']) == 2
    out = capsys.readouterr().out
    assert 'вне образа' in out and ' = ' not in out
    assert bytes(firmware.data) == bytes(64) and not firmware.log


def test_cli_reports_filesystem_failure_without_traceback(monkeypatch, capsys):
    def fail_load(path):
        raise OSError('injected read failure')
    monkeypatch.setattr(cli.core.Firmware, 'load', fail_load)
    assert cli.main(['info', 'ignored.bin']) == 2
    assert 'ошибка чтения или записи файла: injected read failure' in capsys.readouterr().out
