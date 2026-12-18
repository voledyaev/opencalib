#!/usr/bin/env python3
"""Read-only reconciliation of checked legacy markup; never exports passport strings."""
import csv
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('verify_markup_audit', ROOT / 'tools/verify_markup.py')
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


def main():
    source = json.loads((ROOT / 'data/source/markup_source.json').read_text())
    db = json.loads((ROOT / 'data/markup.json').read_text())
    baseline = json.loads((ROOT / 'data/re/legacy_trust/baseline.json').read_text())
    original = {r['software']: r['legacy_verified'] for r in baseline['records']}
    ids = sorted(original)
    assert len(ids) == baseline['cohort_count'] == 53, 'frozen baseline must contain 53 unique IDs'
    roots = [ROOT / 'images/stock_public', ROOT / 'images/stock_public_c166', ROOT / 'images']
    inventories = {}
    for folder in roots:
        inv = folder / 'inventory.csv'
        if inv.exists():
            for row in csv.DictReader(inv.open()):
                inventories[str(folder / row['file'])] = row['sha256'].lower()
        sums = folder / 'SHA256SUMS'
        if sums.exists():
            for line in sums.read_text().splitlines():
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    inventories.setdefault(str(folder / parts[1].lstrip('*')), parts[0].lower())
    records = []
    for sw in ids:
        entry = source['ECU'+sw]
        paths = [folder / (sw+'.bin') for folder in roots if (folder / (sw+'.bin')).is_file()]
        verified = entry.get('verified', {})
        record = {'software': sw, 'legacy_verified': original[sw],
                  'current_verified': {k: v for k, v in verified.items()
                      if k in ('size', 'sha256', 'markup', 'markup_full', 'checksum', 'coverage', 'identity')},
                  'current_trust': {k: v for k, v in db[sw].get('trust', {}).items()
                      if k in ('checked', 'partial', 'scope', 'checked_fields')},
                  'images': []}
        for path in paths:
            data = path.read_bytes()
            r = vm.verify_one(path, entry, expected_software=sw, known_ids=[k[3:] for k in source if k.startswith('ECU')])
            r.pop('ident', None)
            r.pop('file', None)
            r['inventory_sha256'] = inventories.get(str(path))
            r['inventory_matches'] = r['inventory_sha256'] == r['sha256'] if r['inventory_sha256'] else None
            r['location'] = str(path.relative_to(ROOT))
            r['function_mismatches'] = []
            r['function_counts'] = {}
            for name, func in db[sw].get('functions', {}).items():
                edits = func.get('edits', [])
                bad = []
                for edit in edits:
                    addr = edit['addr']
                    actual = data[addr] if 0 <= addr < len(data) else None
                    if actual != edit['stock']:
                        bad.append({'addr': addr, 'stock': edit['stock'], 'actual': actual})
                r['function_counts'][name] = {'edits': len(edits), 'mismatches': len(bad), 'trust': func.get('trust')}
                if bad:
                    r['function_mismatches'].append({'function': name, 'bytes': bad})
            r['param_stock_contract_gaps'] = sorted(db[sw].get('params', {}))
            r['legacy_crc_offset'] = vm.val(entry, 'CRC_offset')
            params = vm.checksum.find_params(data)
            r['native_checksum_geometry'] = {'field': params.field, 'routine': params.routine, 'page_base': params.page_base}
            record['images'].append(r)
        records.append(record)
    output = ROOT / 'data/re/legacy_trust/audit.json'
    output.write_text(json.dumps({'cohort_count': len(ids), 'records': records}, ensure_ascii=False, indent=2)+'\n')
    print('records', len(records), 'missing', [r['software'] for r in records if not r['images']])
    for r in records:
        for image in r['images']:
            if image['csum'] != 'ok' or not image['identity']['matched'] or image['function_mismatches'] or image['inventory_matches'] is not True:
                print(r['software'],image['location'], 'inventory',image['inventory_matches'],'checksum',image['csum'],'identity',image['identity']['reason'],'functions',image['function_mismatches'])


if __name__ == '__main__':
    main()
