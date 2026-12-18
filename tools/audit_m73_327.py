#!/usr/bin/env python3
"""Read-only I/A327 inventory and exact I303 slice comparison, no trust promotion."""
import csv
import hashlib
import json
from pathlib import Path
import re
from opencalib import checksum, dtc
from audit_st10_sets import tables

ROOT = Path(__file__).resolve().parents[1]
IDS = ['I327RA01','I327RA02','I327RB06','I327RC07','I327RD08',
       'A327RA02','A327RB06','A327RC07','A327RD08']


def matches(data, raw):
    return [m.start() for m in re.finditer(re.escape(raw), data[:0x60000]) if not m.start() % 2]


def main():
    source = json.loads((ROOT/'data/source/markup_source.json').read_text())
    db = json.loads((ROOT/'data/markup.json').read_text())
    inventory = {r['file']:r['sha256'] for r in csv.DictReader((ROOT/'images/stock_public_c166/inventory.csv').open())}
    reference = (ROOT/'images/stock_public_c166/I303CE05.bin').read_bytes()
    refsha = hashlib.sha256(reference).hexdigest()
    blocks = []
    for family in ['m73_consumers','m73_permission','st10_aux_sets']:
        evidence = json.loads((ROOT/f'data/re/{family}/I303CE05.json').read_text())
        assert evidence['sha256'] == refsha
        runs = []
        for line in evidence['observations']:
            m = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', line)
            if not m:
                continue
            at, raw = int(m[1],16), bytes.fromhex(m[2])
            assert reference[at:at+len(raw)] == raw
            if runs and runs[-1][0]+len(runs[-1][1]) == at:
                runs[-1][1].extend(raw)
            else:
                runs.append([at,bytearray(raw)])
        for at, raw in runs:
            if len(raw) >= 16:
                blocks.append({'evidence':family,'reference_address':at,'length':len(raw),
                               'sha256':hashlib.sha256(raw).hexdigest(), '_raw':bytes(raw)})
    records = []
    ref_tables = tables(reference)
    for sw in IDS:
        data = (ROOT/f'images/stock_public_c166/{sw}.bin').read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        p = checksum.find_params(data)
        lay = dtc.find_layout(data)
        candidates = tables(data)
        helper_comparisons = []
        # A full 128-byte equality window is only structural evidence, not a proven function extent.
        for helper in sorted({t['helper'] for t in candidates}):
            raw = data[helper:helper+128]
            equals = [h for h in sorted({t['helper'] for t in ref_tables}) if reference[h:h+128] == raw]
            helper_comparisons.append({'address':helper,'window_length':128,'sha256':hashlib.sha256(raw).hexdigest(),'equal_I303CE05_helpers':equals})
        slices = [{**{k:v for k,v in b.items() if k!='_raw'},'exact_matches':matches(data,b['_raw'])}for b in blocks]
        entry = db.get(sw,{})
        r = {'software':sw,'size':len(data),'sha256':sha,'inventory_matches':sha==inventory[sw+'.bin'],
             'source_present':'ECU'+sw in source,'db_present':sw in db,
             'functions':list(entry.get('functions',{})), 'params':list(entry.get('params',{})),
             'checksum':{'matched':checksum.verify(data,p),'field':p.field,'stored':checksum.stored(data,p).hex(),'expected':checksum.expected(data,p).hex(),'routine':p.routine},
             'known_327_ids_in_image':[x for x in IDS if x.encode() in data],
             'monitor_count':lay.count if lay else None,
             'descriptor_candidates':candidates, 'helper_windows':helper_comparisons,
             'exact_reference_slices':slices,'native_cpu_executed':False,'recipe_effect_verified':False}
        records.append(r)
        print(sw,'checksum',r['checksum']['matched'],'tables',len(candidates),'helperwindows',len(helper_comparisons),'exact_slices',sum(bool(s['exact_matches'])for s in slices),'/',len(slices))
    out={'reference_software':'I303CE05','reference_sha256':refsha,'records':records}
    (ROOT/'data/re/m73_327/audit.json').write_text(json.dumps(out,ensure_ascii=False,indent=2)+'\n')


if __name__ == '__main__':
    main()
