"""Read-only M73 trust audit; never merges source or rebuilds shipped data.

Run: uv run python tools/round1_m73_trust.py
"""
import json
from pathlib import Path
import struct

from verify_markup import PAIRS, val, verify_one
from build_db import build_ecu

ROOT = Path(__file__).resolve().parents[1]
SOURCES = json.loads(Path(__file__).with_name('report_text.json').read_text(encoding='utf-8'))['trust']


def report_trust(entry):
    trust = entry['trust'].copy()
    if 'source' in trust:
        trust['source'] = SOURCES.get(trust['source'], trust['source'])
    return trust


def main():
    source = json.loads((ROOT/'data/source/markup_source.json').read_text())
    results = []
    for prefix in 'IA':
        for suffix in ('CD04', 'CE05', 'CF06'):
            sw = prefix+'303'+suffix
            entry = source['ECU'+sw]
            r = verify_one(ROOT/'images/stock_public_c166'/f'{sw}.bin', entry,
                           expected_software=sw, known_ids=[k[3:] for k in source if k.startswith('ECU')])
            r.pop('ident', None)  # Passport strings are irrelevant to trust.
            coverage = []
            # Raw throttle groups carry 0xFFFFFFFF placeholders, remain unknown.
            # Only the four exposed function sets have stock/on/off contracts.
            for index, stock, stride, fmt in PAIRS[:4]:
                addresses, expected = val(entry, index), val(entry, stock)
                if not addresses and not expected:
                    continue
                if fmt == 'double' and expected:
                    expected = struct.unpack('<%dd' % (len(expected)//8), bytes(expected))
                complete = bool(addresses and expected) and len(addresses) == stride*len(expected)
                coverage.append({'field': index, 'addresses':len(addresses or []),
                                 'values':len(expected or []), 'stride':stride, 'complete':complete})
            full = bool(r['total']) and r['total_ok']==r['total'] and r['oob']==0 and all(c['complete'] for c in coverage)
            proposal = {'file':r['file'],'size':r['size'],'sha256':r['sha256'],
                        'markup':f"{r['total_ok']}/{r['total']}", 'markup_full':r['markup_full'],
                        'coverage':r['coverage'], 'identity':r['identity'], 'checksum':r['csum']}
            built = build_ecu('ECU'+sw, dict(entry, verified=proposal))
            results.append({'software':sw,'audit':r,'coverage':coverage,
                            'source_verified':entry.get('verified'),
                            'current_trust':report_trust(build_ecu('ECU'+sw,entry)),
                            'proposed_verified':proposal,'proposed_trust':report_trust(built),
                            'proposed_function_trust':{k:v.get('trust') for k,v in built['functions'].items()}})
            assert full and r['csum']=='ok' and r['identity']['matched'], sw
            assert built['trust']['partial'] and not built['trust']['checked'], sw
            assert all(f['trust']=='checked' for f in built['functions'].values()), sw
            assert all(p['trust']=='unverified' for p in built['params'].values()), sw
            print(f"{sw}: {proposal['markup']} checksum=ok identity=matched partial=true")
    out = ROOT/'data/re/round1_m73'
    out.mkdir(parents=True,exist_ok=True)
    (out/'trust.json').write_text(json.dumps({'scope':'stock bytes and checksum only; no hardware or complete recipe semantics', 'results':results},indent=2)+'\n')


if __name__ == '__main__':
    main()
