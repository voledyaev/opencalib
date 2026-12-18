"""Read-only CRC math must preserve guards and never imply an editable window."""
from dataclasses import replace
import os
from pathlib import Path

import pytest

from opencalib import checksum_m73_crc as crc

ROOT = Path(__file__).parents[1]


def factory(name):
    folders = [Path(os.environ['OPENCALIB_IMAGES'])] if 'OPENCALIB_IMAGES' in os.environ else []
    folders += [ROOT / 'images/stock_public_c166']
    for folder in folders:
        for path in (folder / name, folder / 'stock_public_c166' / name):
            if path.is_file():
                return path.read_bytes()
    pytest.skip('factory image not available: ' + name)


def bit_crc(image, end):
    value = 0xFFFFFFFF
    for offset in range(end):
        octet = 0 if 0x8000 <= offset < 0x18000 else image[offset]
        value ^= octet << 24
        for _ in range(8):
            top = value & 0x80000000
            value = (value << 1) & 0xFFFFFFFF
            if top:
                value ^= 0x04C11DB7
    return value


@pytest.mark.parametrize('profile', crc.PROFILES, ids=lambda p: p.name)
def test_measured_factory_application_field_and_residue(profile):
    data = factory(profile.name)
    actual = crc.params(data)
    assert actual.software == profile.software
    assert actual.field == profile.field
    assert actual.updater == profile.updater
    assert actual.code_sha256 == profile.code_sha256
    assert actual.protected_sha256 == profile.protected_sha256
    assert crc.verify(data, actual) == ()


@pytest.mark.parametrize('payload', [b'', b'\x00', b'\xff', b'123456789', bytes(range(256))])
def test_small_crc_matches_independent_bit_model(payload):
    assert crc._crc(payload, len(payload)) == bit_crc(payload, len(payload))


def test_native_mask_boundaries_match_bit_model():
    data = bytes((i * 73 + 19) & 255 for i in range(0x18002))
    for end in (0x8000, 0x8001, 0x18000, 0x18002):
        assert crc._crc(data, end) == bit_crc(data, end)
    changed = bytearray(data)
    changed[0x8000:0x18000] = bytes(0x10000)
    assert crc._crc(data, len(data)) == crc._crc(changed, len(changed))


@pytest.fixture
def image():
    return factory('I373DB04.bin')


def test_expected_stored_and_mismatch_are_readonly(image):
    mutable = bytearray(image)
    profile = crc.params(mutable)
    assert crc.expected(mutable, profile) == bytes.fromhex('54bd2d2c')
    assert crc.stored(mutable, profile) == bytes.fromhex('54bd2d2c')
    mutable[profile.field] ^= 1
    before = bytes(mutable)
    assert crc.params(mutable) == profile
    expected = crc.expected(mutable, profile)
    actual = crc.stored(mutable, profile)
    assert actual != expected
    [mismatch] = crc.verify(mutable, profile)
    assert mismatch.stored == actual
    assert mismatch.calculated == expected
    assert mismatch.residue != crc.RESIDUE
    assert bytes(mutable) == before
    assert not hasattr(crc, 'repair')
    assert not hasattr(crc, 'write')


@pytest.mark.parametrize('where', ['prefix', 'masked_window', 'code', 'table', 'identifier', 'tail'])
def test_guard_changes_reject_even_if_crc_could_be_recalculated(image, where):
    profile = crc.params(image)
    address = {'prefix': 0, 'masked_window': 0x8000, 'code': profile.updater,
               'table': profile.table + 4, 'identifier': profile.identifier_offset,
               'tail': profile.field + 4}[where]
    changed = bytearray(image)
    changed[address] ^= 1
    before = bytes(changed)
    for read in (crc.params, crc.expected, crc.stored, crc.verify):
        with pytest.raises(crc.UnsupportedProfile):
            read(changed)
    assert bytes(changed) == before


@pytest.mark.parametrize('mutation', ['truncate', 'append'])
def test_unmeasured_size_rejected(image, mutation):
    changed = image[:-1] if mutation == 'truncate' else image + b'\0'
    with pytest.raises(crc.UnsupportedProfile):
        crc.params(changed)


def test_supplied_profile_never_bypasses_fresh_guards(image):
    profile = crc.params(image)
    stale = replace(profile, field=profile.field - 4)
    for read in (crc.expected, crc.stored, crc.verify):
        with pytest.raises(crc.UnsupportedProfile, match='profile changed'):
            read(image, stale)
    changed = bytearray(image)
    changed[profile.updater] ^= 1
    for read in (crc.expected, crc.stored, crc.verify):
        with pytest.raises(crc.UnsupportedProfile):
            read(changed, profile)


def test_exact_profile_inventory():
    assert len(crc.PROFILES) == 30
    assert len({p.name for p in crc.PROFILES}) == 30
