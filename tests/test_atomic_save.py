"""Disk failures must preserve the last complete output and in-memory state."""
import os
import stat
from pathlib import Path

import pytest

from opencalib import core
from _images import STOCK


@pytest.mark.parametrize("raise_error", [True, False])
def test_partial_write_preserves_previous_output_and_removes_temporary(tmp_path, monkeypatch, raise_error):
    output = tmp_path / 'firmware.bin'
    output.write_bytes(b'previous-complete-output')
    firmware = core.Firmware(b'new-firmware-image')
    original_fdopen = core.os.fdopen

    class FailingWriter:
        def __init__(self, fd, mode):
            self.file = original_fdopen(fd, mode)
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.file.close()
        def fileno(self):
            return self.file.fileno()
        def write(self, data):
            written = self.file.write(data[:3])
            if raise_error:
                raise OSError('injected partial write')
            return written

    monkeypatch.setattr(core.os, 'fdopen', FailingWriter)
    with pytest.raises(OSError, match='partial write|неполная запись'):
        firmware.save(str(output), recalc=False)
    assert output.read_bytes() == b'previous-complete-output'
    assert bytes(firmware.data) == b'new-firmware-image' and not firmware.log
    assert sorted(p.name for p in tmp_path.iterdir()) == ['firmware.bin']


def test_replace_failure_does_not_publish_recalculated_checksum(tmp_path, monkeypatch):
    if not Path(STOCK).exists():
        pytest.skip('нет заводского образа')
    firmware = core.Firmware.load(STOCK)
    firmware.data[0x80238] ^= 1
    assert not firmware.verify_checksum()
    before, log = bytes(firmware.data), list(firmware.log)
    output = tmp_path / 'firmware.bin'
    output.write_bytes(b'previous-complete-output')

    def fail_replace(*args):
        raise OSError('injected replace failure')

    monkeypatch.setattr(core.os, 'replace', fail_replace)
    with pytest.raises(OSError, match='replace failure'):
        firmware.save(str(output))
    assert output.read_bytes() == b'previous-complete-output'
    assert bytes(firmware.data) == before and firmware.log == log
    assert sorted(p.name for p in tmp_path.iterdir()) == ['firmware.bin']


def test_save_through_symlink_keeps_link_and_replaces_target(tmp_path):
    output = tmp_path / 'firmware.bin'
    output.write_bytes(b'previous-complete-output')
    output.chmod(0o640)
    link = tmp_path / 'selected.bin'
    link.symlink_to(output.name)
    result = core.Firmware(b'new-firmware-image').save(str(link), recalc=False)
    assert link.is_symlink() and output.read_bytes() == b'new-firmware-image'
    assert output.stat().st_mode & 0o777 == 0o640
    assert result['path'] == str(link) and result['checksum'] is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="нет именованных каналов POSIX")
def test_save_preserves_fifo_target(tmp_path):
    target = tmp_path / "pipe"
    os.mkfifo(target)
    with pytest.raises(OSError, match="обычный файл"):
        core.Firmware(b"new").save(str(target), recalc=False)
    assert stat.S_ISFIFO(target.stat().st_mode)
    assert list(tmp_path.iterdir()) == [target]


def test_save_respects_existing_target_write_access(tmp_path, monkeypatch):
    target = tmp_path / "protected.bin"
    target.write_bytes(b"previous")
    monkeypatch.setattr(core.os, "access", lambda path, mode: False)
    with pytest.raises(PermissionError):
        core.Firmware(b"new").save(str(target), recalc=False)
    assert target.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [target]
