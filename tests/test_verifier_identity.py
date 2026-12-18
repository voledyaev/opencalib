"""Stock bytes and a valid checksum do not establish ownership by filename."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location('identity_verifier', ROOT / 'tools/verify_markup.py')
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
KNOWN = ['I444GI04', 'I428RF09', 'B120ER17', '33XCO305', 'B122HR01', '22XC052S']


def source():
    entry = {}
    for index, stock, stride, fmt in verifier.PAIRS:
        entry[index] = ['i32', [0] if stride == 1 else [1, 2]]
        entry[stock] = ['i32', [7] if stride == 1 else
                        list(struct.pack('<d', 0)) if fmt == 'double' else [0]]
    return entry


def fake_checksum(monkeypatch, canonical=None):
    params = SimpleNamespace(software=canonical) if canonical else object()
    monkeypatch.setattr(verifier.checksum, 'find_params', lambda _: params)
    monkeypatch.setattr(verifier.checksum, 'expected', lambda *_: b'\xaa\x55')
    monkeypatch.setattr(verifier.checksum, 'stored', lambda *_: b'\xaa\x55')


def image(tmp_path, filename, identifiers):
    path = tmp_path / filename
    path.write_bytes(b'\x07' + bytes(15) + b'\x00'.join(s.encode('ascii') for s in identifiers))
    return path


def audit(tmp_path, monkeypatch, expected, identifiers, canonical=None, filename=None):
    fake_checksum(monkeypatch, canonical)
    return verifier.verify_one(image(tmp_path, filename or expected + '.bin', identifiers),
                               source(), expected_software=expected, known_ids=KNOWN)


@pytest.mark.parametrize('canonical', [None, 'I444GI04'])
def test_correct_identity_keeps_complete_byte_evidence(tmp_path, monkeypatch, canonical):
    report = audit(tmp_path, monkeypatch, 'I444GI04', ['I444GI04'], canonical)
    assert report['identity']['matched'] is True
    assert report['identity']['reason'] == 'matched'
    assert report['markup_full'] is True
    assert report['csum'] == 'ok'


def test_same_stock_bytes_and_checksum_cannot_verify_wrong_filename(tmp_path, monkeypatch):
    report = audit(tmp_path, monkeypatch, 'I428RF09', ['I444GI04'])
    assert all(c['complete'] for c in report['coverage'].values())
    assert report['csum'] == 'ok'
    assert report['identity']['known_ids'] == ['I444GI04']
    assert report['identity']['reason'] == 'expected_id_not_found'
    assert report['identity']['matched'] is False
    assert report['markup_full'] is False


def test_canonical_rejects_alias_even_if_secondary_id_is_present(tmp_path, monkeypatch):
    report = audit(tmp_path, monkeypatch, '22XC052S',
                   ['B122HR01', '22XC052S'], 'B122HR01')
    assert report['identity']['known_ids'] == ['B122HR01', '22XC052S']
    assert report['identity']['canonical'] == 'B122HR01'
    assert report['identity']['reason'] == 'canonical_mismatch'
    assert report['identity']['matched'] is False
    assert report['markup_full'] is False
    assert report['csum'] == 'ok'


def test_canonical_primary_accepts_known_secondary_without_guessing(tmp_path, monkeypatch):
    report = audit(tmp_path, monkeypatch, 'B122HR01',
                   ['B122HR01', '22XC052S'], 'B122HR01')
    assert report['identity']['matched'] is True
    assert report['markup_full'] is True


def test_no_canonical_means_multiple_known_ids_are_ambiguous(tmp_path, monkeypatch):
    report = audit(tmp_path, monkeypatch, 'B122HR01', ['B122HR01', '22XC052S'])
    assert report['identity']['reason'] == 'ambiguous_known_ids'
    assert report['identity']['matched'] is False
    assert report['markup_full'] is False


def test_missing_id_and_non_exact_filename_are_rejected(tmp_path, monkeypatch):
    absent = audit(tmp_path, monkeypatch, 'I444GI04', ['NOT_A_SOFTWARE_ID'])
    assert absent['identity']['reason'] == 'no_known_ids'
    renamed = audit(tmp_path, monkeypatch, 'I444GI04', ['I444GI04'],
                    filename='I444GI04_copy.bin')
    assert renamed['identity']['filename_matches_expected'] is False
    assert renamed['identity']['reason'] == 'filename_identity_mismatch'


def test_no_new_argument_preserves_synthetic_coverage_contract(tmp_path, monkeypatch):
    fake_checksum(monkeypatch)
    report = verifier.verify_one(image(tmp_path, 'test.bin', []), source())
    assert report['identity']['matched'] is None
    assert report['identity']['reason'] == 'not_requested'
    assert report['markup_full'] is True
    assert all(c['complete'] for c in report['coverage'].values())


def test_main_passes_source_ids_and_merge_preserves_checksum(tmp_path, monkeypatch, capsys):
    folder = tmp_path / 'images'
    folder.mkdir()
    image(folder, '33XCO305.bin', ['B120ER17'])
    image(folder, 'B120ER17.bin', ['B120ER17'])
    database = tmp_path / 'source.json'
    database.write_text(json.dumps({'ECU33XCO305': source(), 'ECUB120ER17': source()}))
    output = tmp_path / 'report.json'
    monkeypatch.setattr(verifier, 'DB', str(database))
    # Only this source DB owns the known-ID universe; no generic regex or
    # packaged database may accidentally legitimize an alias.
    monkeypatch.setattr(verifier.markup, 'load', lambda: pytest.fail('unexpected packaged DB lookup'))
    fake_checksum(monkeypatch, 'B120ER17')
    monkeypatch.setattr(sys, 'argv', ['verify_markup.py', str(folder), '--merge', '--json', str(output)])
    assert verifier.main() == 0
    results = json.loads(output.read_text())
    merged = json.loads(database.read_text())
    for fid, matched in [('33XCO305', False), ('B120ER17', True)]:
        report = results[fid]
        verified = merged['ECU' + fid]['verified']
        assert report['identity']['matched'] is matched
        assert verified['identity'] == report['identity']
        assert verified['markup_full'] is matched
        assert verified['checksum'] == report['csum'] == 'ok'
    printed = capsys.readouterr().out
    assert 'ID НЕ СОВПАЛ' in printed
    assert 'canonical_mismatch' in printed
    assert 'ID не совпал            : 1' in printed
