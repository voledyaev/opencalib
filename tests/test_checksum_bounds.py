"""A sum over missing bytes cannot be repaired into an apparently valid file."""
from pathlib import Path

import pytest

from opencalib import checksum, core
from _images import STOCK


@pytest.fixture
def truncated():
    if not Path(STOCK).exists():
        pytest.skip('нет заводского образа')
    data = Path(STOCK).read_bytes()
    params = checksum.find_params(data)
    return bytearray(data[:params.field + 4]), params


@pytest.mark.parametrize('operation', [checksum.calc, checksum.expected, checksum.stored,
                                       checksum.verify, checksum.fix])
def test_cached_params_cannot_ignore_missing_summation_tail(truncated, operation):
    data, params = truncated
    before = bytes(data)
    with pytest.raises(checksum.UnsupportedECU, match='диапазон КС'):
        operation(data, params)
    assert bytes(data) == before


def test_truncated_native_image_refuses_recognition_and_save(truncated, tmp_path):
    data, _ = truncated
    with pytest.raises(checksum.UnsupportedECU, match='диапазон КС'):
        checksum.find_params(data)
    firmware = core.Firmware(data)
    output = tmp_path / 'output.bin'
    output.write_bytes(b'previous-complete-output')
    with pytest.raises(checksum.UnsupportedECU, match='диапазон КС'):
        firmware.save(str(output))
    assert output.read_bytes() == b'previous-complete-output'
    assert bytes(firmware.data) == bytes(data) and not firmware.log


@pytest.mark.parametrize('routine,field', [([], 0), ([(0, 3), (1, 3)], 8),
                                         ([(0, 63)], -1), ([(0, 0x4000)], 4),
                                         ([(0, 63), (0, 63)], 4)])
def test_unsupported_geometry_refuses_before_checksum_write(routine, field):
    data = bytearray(0x8000)
    params = checksum.Params(routine, field, page_base=0)
    before = bytes(data)
    with pytest.raises(checksum.UnsupportedECU):
        checksum.fix(data, params)
    assert bytes(data) == before
