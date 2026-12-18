"""Inventory preserved 797-labelled markup and candidate local firmware files.

An embedded software identifier is a candidate match, not architecture proof.
No firmware/source markup is changed; no private dump contents are exported.
"""
import argparse
import hashlib
import json
from pathlib import Path

from opencalib import markup

REASONS = json.loads(Path(__file__).with_name('report_text.json').read_text(encoding='utf-8'))['diagnostics']


def audit(folder):
    entries = {sw: entry for sw, entry in markup.load().items() if entry.get('type') == '797+'}
    candidates = {sw: [] for sw in entries}
    checked = 0
    for path in sorted(folder.rglob('*')):
        if not path.is_file() or path.suffix.lower() not in ('.bin', '.hex'):
            continue
        data = path.read_bytes()
        checked += 1
        for sw in entries:
            at = data.find(sw.encode('ascii'))
            if at >= 0:
                # Record content identity, never dump identification strings or paths.
                candidates[sw].append({'sha256': hashlib.sha256(data).hexdigest(),
                                       'size': len(data), 'identifier_offset': at,
                                       'format': path.suffix.lower(), 'architecture_verified': False})
    reports = []
    for sw, entry in entries.items():
        functions = {}
        for name, function in entry.get('functions', {}).items():
            edits = function.get('edits', [])
            addresses = [e['addr'] for e in edits]
            problems, targets = [], {}
            for edit in edits:
                a, stock, off = edit['addr'], edit['stock'], edit['off']
                if a < 0 or not (0 <= stock <= 255 and 0 <= off <= 255):
                    problems.append({'address': a, 'problem': 'invalid address/byte'})
                if a in targets and targets[a] != (stock, off):
                    problems.append({'address': a, 'problem': 'conflicting edits'})
                targets[a] = stock, off
            functions[name] = {'edits': len(edits), 'minimum_address': min(addresses) if addresses else None,
                               'maximum_address': max(addresses) if addresses else None,
                               'structural_problems': problems, 'stock_bytes_verified': False,
                               'functional_effect_verified': False}
        reason = entry.get('unsupported')
        reports.append({'software': sw, 'database_type': entry['type'],
                        'architecture': 'not established', 'checksum_supported': bool(entry.get('checksum_profile')),
                        'unsupported_reason': REASONS.get(reason, reason),
                        'functions': functions, 'candidate_images': candidates[sw]})
    return {'scope': 'preserved markup and local identifier search; no disassembly/ECU validation',
            'files_scanned': checked, 'versions': len(reports), 'entries': reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if not args.images.is_dir():
        parser.error('image directory does not exist')
    report = audit(args.images)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps({'versions': report['versions'], 'files_scanned': report['files_scanned'],
                      'versions_with_candidates': sum(bool(e['candidate_images']) for e in report['entries']),
                      'structural_problems': sum(len(f['structural_problems']) for e in report['entries'] for f in e['functions'].values())}))


if __name__ == '__main__':
    main()
