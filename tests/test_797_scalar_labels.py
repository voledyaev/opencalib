"""Raw scalar roles require own native proof and intact own consumer code."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess

import pytest

from opencalib import checksum_b120, core, markup
from _images import DIR

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / 'data/re/797_scalar_groups'
MANIFEST = FOLDER / 'scalar_manifest.json'
CONTRACT = json.loads(MANIFEST.read_text())
PROFILES = {p['software']: p for p in CONTRACT['profiles']}
RAW_SOURCE = json.loads((ROOT / 'data/source/markup_source.json').read_text())


@pytest.fixture(params=sorted(checksum_b120.PROFILES))
def firmware(request):
    path = Path(DIR) / 'stock_public_797' / (request.param + '.bin')
    if not path.exists():
        pytest.skip('нет заводского образа ' + request.param)
    return core.Firmware.load(str(path))


def test_measured_raw_labels_widths_order_and_context_per_profile(firmware):
    sw = firmware.sw_id
    row = PROFILES[sw]
    assert set(PROFILES) == set(checksum_b120.PROFILES)
    assert hashlib.sha256(firmware.data).hexdigest() == row['source_sha256']
    fuel, fuel_values = firmware.read_param('Ind_FuelOff')
    vent, vent_values = firmware.read_param('Ind_Vent')
    assert [s.addr for s in fuel.slots] == row['fuel_words']
    assert [s.addr for s in vent.slots] == row['vent_slots']
    assert fuel_values == row['fuel_values'] and vent_values == row['vent_values']
    assert [s.label for s in fuel.slots] == ['режим 0', 'режим 1']
    assert [s.label for s in vent.slots] == ['снятие флага 1', 'установка флага 1', 'снятие флага 2', 'установка флага 2']
    assert fuel.limits == (0, 65535) and vent.limits == (0, 255)
    assert not fuel.ordered_pairs and list(map(list, vent.ordered_pairs)) == [[0, 1], [2, 3]]
    assert all(vent_values[a] <= vent_values[b] for a, b in vent.ordered_pairs)
    expected_guard = ({'addr': 0, 'size': 0xB0000, 'sha256': row['code_guard']['sha256']},)
    for p in (fuel, vent):
        assert p.trust == 'experimental' and p.raw_units and p.unit == 'ед. кода'
        assert p.safe is None and 'Runtime-контекст DPP' in p.note
        assert p.code_guards == expected_guard
    # New role labels must not promote the independent recipe/ECU trust.
    source = RAW_SOURCE['ECU' + sw].get('verified', {})
    assert markup.get(sw)['trust']['checked'] is bool(source.get('markup_full') and source.get('checksum') == 'ok')


def test_hysteresis_inversion_rejects_all_changes_atomically_but_modes_are_independent(firmware):
    original, log = bytes(firmware.data), list(firmware.log)
    _, values = firmware.read_param('Ind_Vent')
    invalid = list(values)
    invalid[0] = invalid[1] + 1
    invalid[3] = min(255, invalid[3] + 1)
    with pytest.raises(ValueError, match='не должен быть выше'):
        firmware.set_param('Ind_Vent', invalid)
    assert bytes(firmware.data) == original and firmware.log == log
    _, values = firmware.read_param('Ind_Vent')
    firmware.set_param('Ind_Vent', [values[1], values[1], values[3], values[3]])
    for values in ([30000, 10000], [10000, 30000]):
        firmware.set_param('Ind_FuelOff', values)
        assert firmware.read_param('Ind_FuelOff')[1] == values


@pytest.mark.parametrize('target', ['hysteresis0', 'counter', 'helper'])
def test_own_consumer_code_rejects_read_and_set_before_mutation(firmware, target):
    row = PROFILES[firmware.sw_id]
    if target == 'helper':
        address = row['blocks']['selected']['decoded']['helper_end'] - 1
    else:
        address = row['blocks'][target]['entry'] + 2
    firmware.data[address] ^= 1
    before, log = bytes(firmware.data), list(firmware.log)
    for field, values in (('Ind_Vent', [90, 100, 90, 100]), ('Ind_FuelOff', [1000, 2000])):
        with pytest.raises(ValueError, match='код потребителя'):
            firmware.read_param(field)
        with pytest.raises(ValueError, match='код потребителя'):
            firmware.set_param(field, values)
    assert bytes(firmware.data) == before and firmware.log == log


@pytest.mark.parametrize('sw,request_bit,also', [('B126ES01', 5, 4), ('B122HR91', 5, 4), ('22YB072S', 5, 4),
                                         ('22YC041S', 6, 5), ('B126ER02', 6, 5)])
def test_five_distinct_output_mappings_keep_own_native_group(sw, request_bit, also):
    row = PROFILES[sw]
    d = row['blocks']['selected']['decoded']
    assert (d['flag_word'], d['request_bit'], d['also_set_bit']) == (0xFD16, request_bit, also)
    evidence = json.loads((FOLDER / row['native_evidence']).read_text())
    assert evidence['invocation_parameters'][17:20] == [0xFD16, request_bit, also]
    assert evidence['case_counts']['selected'] in (64, 68)
    assert markup.get(sw)['params']['Ind_FuelOff']['slot_labels'] == ['режим 0', 'режим 1']


def builder():
    return runpy.run_path(str(ROOT / 'tools/build_db.py'))


@pytest.mark.parametrize('sw', sorted(checksum_b120.PROFILES))
def test_generated_database_is_reproducible_for_every_measured_profile(sw):
    generated = builder()['build_ecu']('ECU' + sw, copy.deepcopy(RAW_SOURCE['ECU' + sw]))
    assert generated == markup.get(sw)


@pytest.mark.parametrize('change', ['missing', 'fuel_byte_order', 'vent_slot_order', 'slot_role', 'own_address',
                                    'source_sha', 'group_owner', 'decoded_source', 'helper_sha', 'consumer_sha', 'native_count'])
def test_build_refuses_missing_or_inconsistent_native_contract(monkeypatch, change):
    sw = 'B126ER02'
    source = copy.deepcopy(RAW_SOURCE['ECU' + sw])
    manifest = copy.deepcopy(CONTRACT)
    row = next(r for r in manifest['profiles'] if r['software'] == sw)
    native_path = FOLDER / row['native_evidence']
    native = json.loads(native_path.read_text())
    if change == 'missing':
        del source['Ind_Vent']
    elif change == 'fuel_byte_order':
        row['source_fuel_byte_order'].reverse()
    elif change == 'vent_slot_order':
        source['Ind_Vent'][1] = list(reversed(row['source_vent_slot_order']))
    elif change == 'slot_role':
        row['vent_slot_roles'][0]['role'] = 'on1'
    elif change == 'own_address':
        row['fuel_slot_roles'][0]['address'] += 1
    elif change == 'source_sha':
        row['source_sha256'] = '0' * 64
    elif change == 'group_owner':
        row['native_representative'] = 'B120EQ16'
    elif change == 'decoded_source':
        row['blocks']['selected']['decoded']['source_logical'] ^= 2
    elif change == 'helper_sha':
        row['blocks']['selected']['decoded']['helper_sha256'] = '0' * 64
    elif change == 'consumer_sha':
        row['blocks']['counter']['sha256'] = '0' * 64
    elif change == 'native_count':
        native['case_counts']['counter'] = 49
    original_read = Path.read_text
    def read_text(path, *args, **kwargs):
        if path == MANIFEST:
            return json.dumps(manifest)
        if path == native_path:
            return json.dumps(native)
        return original_read(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'read_text', read_text)
    with pytest.raises(ValueError, match='797 scalar proof'):
        builder()['build_ecu']('ECU' + sw, source)


def test_both_generated_database_copies_match_clean_build(tmp_path):
    source_path = ROOT / 'data/source/markup_source.json'
    original = source_path.read_bytes()
    target = tmp_path / 'markup.json'
    result = subprocess.run(['uv', 'run', 'python', str(ROOT / 'tools/build_db.py'), str(source_path), str(target)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert target.read_bytes() == (ROOT / 'data/markup.json').read_bytes() == (ROOT / 'src/opencalib/data/markup.json').read_bytes()
    assert source_path.read_bytes() == original
