"""Field-level stock evidence must not promote unrelated parameters."""
from pathlib import Path
import runpy

import pytest

ROOT = Path(__file__).parents[1]
verify = runpy.run_path(str(ROOT / 'tools/verify_markup.py'))
build = runpy.run_path(str(ROOT / 'tools/build_db.py'))['build_ecu']


def source(addresses=None, stock=None):
    return {'Index_DK1':['i32', [1] if addresses is None else addresses],
            'DK1_stok':['i32', [7] if stock is None else stock],
            'DK1_Off':['i32', [0]], 'Ind_Vent':['i32', 3],
            'Ind_FuelOff':['i32', 4]}


def audit(tmp_path, monkeypatch, entry):
    path = tmp_path/'test.bin'
    path.write_bytes(bytes([0,7,0,0,0,0]))
    checksum = verify['checksum']
    monkeypatch.setattr(checksum, 'find_params', lambda _: None)
    monkeypatch.setattr(checksum, 'expected', lambda *_: b'OK')
    monkeypatch.setattr(checksum, 'stored', lambda *_: b'OK')
    return verify['verify_one'](path, entry)


def test_function_evidence_does_not_promote_scalar(tmp_path, monkeypatch):
    entry = source()
    report = audit(tmp_path, monkeypatch, entry)
    entry['verified'] = {'coverage':report['coverage'], 'checksum':'ok', 'markup_full':False,
                         'identity':{'matched':True}}
    ecu = build('ECUTEST', entry)
    assert ecu['functions']['dk1']['trust'] == 'checked'
    assert all(p['trust'] == 'unverified' for p in ecu['params'].values())
    assert ecu['trust']['checked'] is False
    assert ecu['trust']['partial'] is True
    assert ecu['trust']['checked_fields'] == ['Index_DK1']


@pytest.mark.parametrize(('addresses','stock'), [([], [7]), ([1,2],[7]),
                                                   ([99],[7]), ([-1],[7]), ([1],[8])])
def test_incomplete_or_wrong_field_cannot_be_checked(tmp_path, monkeypatch, addresses, stock):
    entry = source(addresses, stock)
    report = audit(tmp_path, monkeypatch, entry)
    assert report['coverage']['Index_DK1']['complete'] is False
    entry['verified'] = {'coverage':report['coverage'], 'checksum':'ok', 'markup_full':True,
                         'identity':{'matched':True}}
    ecu = build('ECUTEST', entry)
    assert ecu['trust']['checked'] is False
    assert ecu['functions'].get('dk1', {}).get('trust') != 'checked'


def test_legacy_without_coverage_preserves_trust():
    entry = source()
    entry['verified'] = {'markup_full':True, 'checksum':'ok'}
    ecu = build('ECUTEST', entry)
    assert ecu['trust']['checked'] is True
    assert ecu['functions']['dk1']['trust'] == 'checked'
    assert all(p['trust'] == 'checked' for p in ecu['params'].values())
    assert 'partial' not in ecu['trust']


def test_checksum_failure_blocks_field_evidence():
    entry = source()
    entry['verified'] = {'coverage':{'Index_DK1':{'complete':True}}, 'checksum':'mismatch',
                         'identity':{'matched':True}}
    assert build('ECUTEST',entry)['functions']['dk1']['trust'] == 'unverified'


@pytest.mark.parametrize('identity', [{}, {'matched':False}, {'matched':None}])
def test_field_coverage_without_matching_identity_cannot_be_promoted(identity):
    entry = source()
    entry['verified'] = {'coverage':{'Index_DK1':{'complete':True}}, 'checksum':'ok',
                         'identity':identity}
    ecu = build('ECUTEST', entry)
    assert not ecu['trust']['checked']
    assert ecu['functions']['dk1']['trust'] == 'unverified'


def test_noncontiguous_u16_and_short_float64_are_not_complete(tmp_path, monkeypatch):
    entry = source()
    entry.update({'Index_DZ':['i32',[1,3]], 'DZ_Stok':['i32',[7]],
                  'Index_ADC_DZ':['i32',[1,2]], 'ADC_DZ':['i32',[0]]})
    coverage = audit(tmp_path,monkeypatch,entry)['coverage']
    assert coverage['Index_DZ']['complete'] is False
    assert coverage['Index_ADC_DZ']['complete'] is False
