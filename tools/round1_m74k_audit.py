"""Read-only bounded audit of the two-sample DK1 permission proof gap."""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'data/re/round1_m74k'

REASONS = json.loads(Path(__file__).with_name('report_text.json').read_text(encoding='utf-8'))['diagnostics']


def main():
    listing = ROOT / 'data/re/m74k_permission/I428RF09_connections.txt'
    rows = []
    for line in listing.read_text().splitlines():
        match = re.fullmatch(r'([0-9A-Fa-f]{6})\s+([0-9a-f]+)\s+(.+)', line)
        if match and 0x444f4 <= int(match[1], 16) < 0x447f4:
            rows.append((int(match[1], 16), bytes.fromhex(match[2]), match[3]))
    cursor = 0x444f4
    for address, code, _ in rows:
        assert address == cursor, (hex(cursor), hex(address))
        cursor += len(code)
    assert cursor == 0x447f4
    results = {}
    database = json.loads((ROOT / 'data/markup.json').read_text())
    prior = json.loads((ROOT / 'data/re/existing_sets/audit.json').read_text())
    for software in ('I428RF09', 'I429RF02'):
        image = (ROOT / 'images/stock_public_c166' / (software + '.bin')).read_bytes()
        sha = hashlib.sha256(image).hexdigest()
        followup = json.loads((ROOT / f'data/re/m74k_dk1_followup/{software}.json').read_text())
        adaptation = json.loads((ROOT / f'data/re/m74k_adaptation/{software}.json').read_text())
        assert sha == followup['sha256'] == adaptation['sha256']
        assert adaptation['locations']['upper_curve_gate'] == 0x444f4
        assert adaptation['locations']['lower_curve_gate'] == 0x4473e
        assert adaptation['locations']['permission'] == 0x447f4
        calls = []
        relocated_descriptors = []
        for address, code, text in rows:
            actual = image[address:address + len(code)]
            if text.startswith('calls '):
                assert actual[:2] == code[:2] and len(code) == 4
                target = (actual[1] << 16) | int.from_bytes(actual[2:], 'little')
                calls.append({'address': hex(address), 'target': hex(target), 'bytes': actual.hex(),
                              'body_audited_this_round': False})
            elif software == 'I429RF02' and address in (0x4453e, 0x44572, 0x446c8, 0x4472a):
                assert actual[:2] == code[:2] == bytes.fromhex('e6fc')
                assert int.from_bytes(actual[2:], 'little') == int.from_bytes(code[2:], 'little') - 0x54
                relocated_descriptors.append({'address': hex(address), 'bytes': actual.hex()})
            else:
                assert actual == code, (software, hex(address))
        # Report prior firmware results, without relabelling them as a fresh run.
        outputs = followup['curve_outputs']['original_recipe']
        assert len(outputs) == 256 and max(outputs) == 2560 and outputs[125] == 2560
        old = next(item for item in prior['images'] if item['software'] == software)
        assert old['sha256'] == sha
        functions = {}
        for key, function in database[software]['functions'].items():
            reason = function.get('error')
            functions[key] = {'current_error': REASONS.get(reason, reason),
                              'prior_byte_pipeline': old['functions'][key]['status'],
                              'ecu_functional_effect_verified': False}
        results[software] = {
            'sha256': sha, 'size': len(image), 'checked': database[software]['trust']['checked'],
            'continuous_span': ['0x444f4', '0x447f4'], 'instructions_checked': len(rows),
            'bytes_equal_except_validated_calls_and_descriptor_relocations': True,
            'relocated_descriptors': relocated_descriptors, 'direct_calls': calls,
            'first_load_read': '0x444f8: CMP r4,[EXTP 0x3d:0x68]',
            'second_load_read': '0x44742: CMP r4,[EXTP 0x3d:0x68]',
            'F4068_unchanged_between_reads_proven': False,
            'interrupt_interference_excluded': False,
            'functions': functions,
            'parameter_keys': list(database[software]['params']),
            'hardware_executed': False,
        }
    report = {
        'scope': 'bounded static evidence audit; no new firmware execution',
        'listing_sha256': hashlib.sha256(listing.read_bytes()).hexdigest(),
        'samples': 'L1 and L2 are separate reads of F4068; equality not proven',
        'necessary_curve_conditions': 'L1 <= upper_curve AND L2 > lower_curve',
        'constant_sample_special_case': 'If L1 == L2, lower_curve < L1 <= upper_curve',
        'zero_curve_control': 'For upper=lower=0, L1=0,L2=1 is a logical witness only; not runtime reachability',
        'original_recipe_witness': 'At first-curve input 125, upper=2560, lower=0; L1=L2=1 permits these two curve conditions only',
        'images': results,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'audit.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'images': {s: {'instructions': r['instructions_checked'],
                                     'calls': r['direct_calls']} for s, r in results.items()}}, indent=2))


if __name__ == '__main__':
    main()
