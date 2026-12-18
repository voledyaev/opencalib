"""Audit B120EQ16 scalar calibration consumers with actual DPP mapping."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/b120_scalars'
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory-only',action='store_true')
    args=parser.parse_args();OUT.mkdir(parents=True,exist_ok=True)
    path=ROOT/'images/stock_public_797/B120EQ16.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
    locations=[(0x3c884,35),(0x3c9d0,33),(0x9d27e,48),(0x45aa0,20),(0x21530,8),(0x20fdc,16),(0x9d30c,30)]
    locations += [(0x435c6,4),(0x43642,5),(0xa8d8e,5)]
    listing=[v for address,count in locations for v in [hex(address),str(count)]]
    probe=[] if args.inventory_only else ['-postScript','ProbeMoveFlags.java','-postScript','ProbeBitMove.java','-postScript','ProbeB120Scalars.java']
    with tempfile.TemporaryDirectory(prefix='opencalib-b120-scalars-') as project:
        command=[GH,project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,*probe,'-postScript','ListAt.java',*listing]
        run=subprocess.run(command,capture_output=True,text=True,timeout=300)
    output=run.stdout+run.stderr
    if run.returncode or 'ERROR' in output or 'STOP:' in output:raise RuntimeError(output[-8000:])
    records=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
    for record in records:
        m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',record)
        if m:
            address=int(m[1],16);raw=bytes.fromhex(m[2]);assert data[address:address+len(raw)]==raw
    if not args.inventory_only:
        if 'RESULT cases=' not in output or '42/42 move/PSW' not in output or '8/8 passed' not in output:raise RuntimeError(output[-8000:])
        result_line=next(record for record in records if record.startswith('RESULT cases='))
        counts=re.fullmatch(r'RESULT cases=(\d+) fan=(\d+) counter=(\d+) selected=(\d+) aliases=(\d+) PASS',result_line)
        (OUT/'B120EQ16.json').write_text(json.dumps({'sha256':sha,'native_cases':int(counts[1]),'case_counts':dict(zip(['u8_hysteresis','u16_counter','selected_mode_output','DPP0_alias_controls'],map(int,counts.groups()[1:]))),'scope':'native raw scalar consumers; no physical units or hardware proof',
            'observations':records,'physical_RPM_scale_verified':False,'physical_temperature_scale_verified':False,
            'fan_function_identity_verified':False,'hardware_executed':False,'runtime_DPP_context_verified':False},indent=2)+'\n')
    (OUT/'B120EQ16_inventory.txt').write_text('\n'.join(records)+'\n')
    print('B120EQ16: '+('inventory checked' if args.inventory_only else 'native scalar probes passed'),flush=True)


if __name__=='__main__':main()
