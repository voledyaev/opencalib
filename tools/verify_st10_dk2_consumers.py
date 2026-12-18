"""Trace bounded downstream ST10 DK2 consumers; no hardware or firmware writes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/st10_dk2_consumers'
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'
SOFTWARE=['I428RF09','I429RF02']+[f'{p}303{s}' for p in 'IA' for s in ('CD04','CE05','CF06')]
MULTIPLY=bytes.fromhex('1b5af2f50efe1b4b02f50efe1b4a02f50cfef2f40efedb00')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--software',nargs='+',default=SOFTWARE)
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    db=json.loads((ROOT/'data/markup.json').read_text())
    for sw in args.software:
        path=ROOT/'images/stock_public_c166'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
        previous=json.loads((ROOT/f'data/re/st10_dk2_effect/{sw}.json').read_text())
        assert previous['sha256']==sha
        location=next(v.split() for v in previous['locations'] if v.startswith('option '))
        entry,counter,flag,bit=int(location[1],16),int(location[2],16),int(location[3],16),int(location[4])
        call=data[entry+108:entry+112]
        assert call[:1]==b'\xda'
        helper=(call[1]<<16)|int.from_bytes(call[2:],'little')
        assert data[helper:helper+24]==MULTIPLY
        assert data[entry+138:entry+142]==call
        assert data[entry+218:entry+220]==bytes.fromhex('f2f9')
        stored=int.from_bytes(data[entry+220:entry+222],'little')
        assert data[entry+222:entry+224]==bytes.fromhex('f2f7')
        assert int.from_bytes(data[entry+224:entry+226],'little')==stored+2
        assert data[entry+242:entry+250]==bytes.fromhex('d7403d00f6f24806')
        stop=entry+250
        edits=db[sw]['functions']['dk2']['edits']
        for edit in edits:assert data[edit['addr']]==edit['stock']
        cal=next(e['addr'] for e in edits if e['addr']&0xfff==0x2b9)-0x2b9
        family='m74k_sets' if sw[1:4] in ('428','429') else 'm73_sets'
        old=json.loads((ROOT/f'data/re/{family}/{sw}.json').read_text())
        mask=old['monitor_mask'];assert old['monitor_count']==62
        prefix=bytes.fromhex('d740')+bytes([cal>>14,0])+bytes.fromhex('f3fe')+((cal+0x22c)&0x3fff).to_bytes(2,'little')+bytes.fromhex('4af7fc0f7d05')
        signal_hits=[m.start() for m in re.finditer(re.escape(prefix),data) if m.start()%2==0]
        assert len(signal_hits)==1
        signal=signal_hits[0]
        pack_prefix=bytes.fromhex('d7403d00f2fc8a027c5cf04cb980')
        pack_hits=[m.start() for m in re.finditer(re.escape(pack_prefix),data) if m.start()%2==0]
        assert len(pack_hits)==1
        pack=pack_hits[0]
        manifest=OUT/f'{sw}_patches.txt'
        manifest.write_text(''.join(f"{e['addr']:x} {e['stock']:02x} {e['off']:02x}\n" for e in edits))
        reads=[m.start() for m in re.finditer(rb'\xf2.\x8a\x02',data,re.S) if m.start()%2==0]
        searches={name:[hex(m.start()) for m in re.finditer(pattern,data,re.S) if m.start()%2==0]
                  for name,pattern in [('JB_JNB_FD22_bit6',rb'[\x8a\x9a]\x11.\x60'),('bit_copy_FD22_bit6',rb'[\x3a\x4a\x5a\x6a\x7a]\x11.[\x60-\x6f]'),('direct_word_FD22',rb'\xf2.\x22\xfd'),('direct_byte_FD22',rb'\xf3.\x22\xfd')]}
        listing=[hex(entry),'91',hex(helper),'10',hex(signal),'10',hex(pack),'5']
        probe_args=list(map(str,[hex(entry),hex(stop),hex(cal),hex(counter),hex(flag),bit,hex(stored),hex(helper),hex(signal),hex(pack),hex(mask),manifest]))
        with tempfile.TemporaryDirectory(prefix='opencalib-dk2-consumers-') as temporary:
            command=[GH,temporary,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeMoveFlags.java','-postScript','ProbeBitMove.java','-postScript','ProbeSt10Dk2Consumers.java',*probe_args,'-postScript','ListAt.java',*listing]
            run=subprocess.run(command,capture_output=True,text=True,timeout=300)
        output=run.stdout+run.stderr
        if run.returncode or 'ERROR' in output or 'STOP:' in output or 'RESULT cases=210 PASS' not in output or '42/42 move/PSW' not in output or '8/8 passed' not in output:raise RuntimeError(output[-10000:])
        records=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
        checked=0
        for record in records:
            match=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',record)
            if match:
                address=int(match[1],16);raw=bytes.fromhex(match[2]);assert data[address:address+len(raw)]==raw;checked+=1
        result={'sha256':sha,'native_cases':210,'continuous_option_path':{'entry':hex(entry),'stop_before':hex(stop),'output':'F4648','counter':hex(counter),'flag':f'{flag:X}.{bit}','remembered_u32':hex(stored),'multiply_helper':hex(helper)},
                'signal_to_buffer':{'producer':hex(signal),'consumer':hex(pack),'explicit_PC_gap':True,'output':'byte[r0] at injected r0=A000'},
                'F428A_direct_read_candidates':[hex(a) for a in reads],
                'FD22_6_bounded_signature_search':searches,'search_is_complete_reader_inventory':False,
                'listing_instructions_bytes_checked':checked,'hardware_executed':False,'whole_DK2_effect_verified':False,'observations':records}
        (OUT/f'{sw}.json').write_text(json.dumps(result,indent=2)+'\n')
        (OUT/f'{sw}_inventory.txt').write_text('\n'.join(records)+'\n')
        print(sw+': 210 native cases passed',flush=True)


if __name__=='__main__':main()
