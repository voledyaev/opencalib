"""Read-only I327 RC07/RA01 downstream diagnostic consumer probes."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from derive_c166fam import monitors
from opencalib import dtc
ROOT=Path(__file__).resolve().parents[1]
HEADLESS='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def scan(data,word,bit):
    refs=[];idx=(word-0xfd00)//2
    for at in range(0,0x60000-4,2):
        b=data[at:at+4]
        if b[0]in(0x8a,0x9a)and b[1]==idx and b[3]>>4==bit:refs.append({'address':at,'kind':'branch_read','bytes':b.hex()})
        if b[0]in(0x4a,0x3a)and b[1]==idx and b[3]>>4==bit:refs.append({'address':at,'kind':'copy_read','bytes':b.hex()})
        if b[0]in(0x4a,0x3a)and b[2]==idx and b[3]&15==bit:refs.append({'address':at,'kind':'copy_write','bytes':b.hex()})
        if b[0]in((bit<<4)|0xe,(bit<<4)|0xf)and b[1]==idx:refs.append({'address':at,'kind':'set_clear','bytes':b[:2].hex()})
    return refs


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--software',nargs='+',default=['I327RC07','I327RA01']);p.add_argument('--inspect',action='store_true');args=p.parse_args()
    inv={r['file']:r['sha256']for r in csv.DictReader((ROOT/'images/stock_public_c166/inventory.csv').open())}
    for sw in args.software:
        path=ROOT/f'images/stock_public_c166/{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest();assert sha==inv[sw+'.bin']
        guards=json.loads((ROOT/'data/re/m73_327_downstream/native_layouts.json').read_text())[sw]
        assert guards['factory_sha256']==sha
        for span in guards['ranges']:
            assert hashlib.sha256(data[span['start']:span['start']+span['length']]).hexdigest()==span['sha256'],span['role']
        assert sw.encode('ascii')in data
        layout=monitors(data);validated=dtc.find_layout(data);assert validated is not None
        assert validated.mask==layout['mask'] and validated.count==layout['n'] and list(validated.tables)==layout['tables']
        own_monitors={m.index:m for m in dtc.read(data,validated)}
        states=[]
        for i in range(layout['n']):
            codes=list(own_monitors[i].codes)if i in own_monitors else []
            if any(c in (0x300,0x301,0x302,0x303,0x304,0x363,0x1301,0x1302,0x1303,0x1304)for c in codes):states.append({'index':i,'state':layout['arr']+2*i,'mask':layout['mask']+i,'mask_value':data[layout['mask']+i],'codes':[f'P{c:04X}'for c in codes]})
        refs={name:scan(data,word,bit)for name,word,bit in [('inhibit',0xfd8e,5 if sw=='I327RC07'else 2),('copied',0xfd1c,12),('other',0xfd44,10),('barrier',0xfd8e,6 if sw=='I327RC07'else 3)]}
        previous=json.loads((ROOT/'data/re/m73_327_composed/native_layouts.json').read_text())[sw]
        assert previous['factory_sha256']==sha
        for span in previous['ranges']:
            assert hashlib.sha256(data[span['start']:span['start']+span['length']]).hexdigest()==span['sha256']
        if sw=='I327RC07':
            producer=previous['source_entry'];calls=[{'call':previous['source_call'],'helper':previous['source_helper']},{'call':previous['call'],'helper':previous['helper']}]
            barrier_writes=[r['address']for r in refs['barrier']if r['kind']=='copy_write'];assert len(barrier_writes)==1;producer_end=barrier_writes[0]+4;export=0x4e244
        else:
            producer=previous['entry'];producer_end=previous['stop'];calls=previous['calls'];export=0x4dd90
        writer=0x3d310
        writer_matches=list(re.finditer(rb'\xf2\xfc(..)\xd7\x40\x18\x00\x42\xfc\xc2\x05',data[writer:writer+124],re.S));assert len(writer_matches)==1;writer_counter=int.from_bytes(writer_matches[0][1],'little')
        diag_signature=bytes.fromhex('d7403d00f2fcd006d7403d0002fcd206d7403d0002fccc06d7403d0002fcce06')
        dh=[m.start()for m in re.finditer(re.escape(diag_signature),data)if m.start()%2==0];assert len(dh)==1;diagnostic=dh[0]
        callers=[i for i in range(0,0x60000-4,2)if data[i]==0xda and ((data[i+1]<<16)|int.from_bytes(data[i+2:i+4],'little'))==diagnostic];assert callers
        counter=0xa14a if sw=='I327RC07'else 0xa150
        operands={}
        for address in [counter,0x8e4]:
            operands[hex(address)]=[{'address':i,'bytes':data[i:i+4].hex(),'previous4':data[max(0,i-4):i].hex()}for i in range(0,0x60000-4,2)if data[i+2:i+4]==address.to_bytes(2,'little')and data[i]in(0xf2,0xf3,0xc2,0x42,0x43,0xf6,0xf7,0x24,0x25,0x65,0x75)]
        locations=[r['address']for r in refs['copied']if r['kind']=='branch_read']
        locations += [0x51aa0,0x4e244,0x3d350]if sw=='I327RC07'else[0x51754,0x4dd90,0x3d350]
        with tempfile.TemporaryDirectory(prefix='m73327-down-')as work:
            cmd=[HEADLESS,work,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha]
            if not args.inspect:
                cmd+=['-postScript','ProbeMoveFlags.java','-postScript','ProbeM73327Downstream.java',hex(diagnostic),hex(producer),hex(producer_end),hex(calls[0]['helper']),*[f"{x['call']:x}:{x['helper']:x}"for x in calls],hex(export),str(sw=='I327RC07').lower(),hex(writer),hex(writer_counter),hex(layout['trans']),hex(layout['sel']),*map(hex,validated.tables)]
            cmd+=['-postScript','ListAt.java']
            for loc in locations:cmd += [hex(loc),'175' if loc in (0x51aa0,0x51754) else '30']
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        out=result.stdout+result.stderr
        if result.returncode or'ERROR'in out:raise RuntimeError('\n'.join(line for line in out.splitlines() if 'error:' in line or 'ERROR' in line or 'Exception' in line or 'ProbeM73327Downstream.java:' in line))
        if not args.inspect and any(marker not in out for marker in ['RESULT 40 downstream monitor cases passed;','RESULT 20 producer-to-monitor cases passed;','RESULT 2 deferred-summary visits passed;','RESULT 5 export copy cases passed;','RESULT 18 FD44.10 writer cases passed;','RESULT 20 native monitor translation cases passed;','RESULT 2 writer-to-producer-to-monitor cases passed;','RESULT 42/42 move/PSW cases passed']):raise RuntimeError('\n'.join(line for line in out.splitlines() if 'error:' in line or 'ERROR' in line or 'Exception' in line or 'ProbeM73327Downstream.java:' in line))
        obs=[s.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip()for s in out.splitlines()if'.java> 'in s]
        for line in obs:
            m=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if m:
                at=int(m[1],16);b=bytes.fromhex(m[2]);assert data[at:at+len(b)]==b
        report={'software':sw,'sha256':sha,'monitor_layout':layout,'validated_layout':{'mask':validated.mask,'count':validated.count,'tables':list(validated.tables)},'full_body_guards':guards,'misfire_monitors':states,'bit_reference_candidates':refs,'operand_reference_candidates':operands,'observations':obs,'native_executed':not args.inspect,'diagnostic_entry':diagnostic,'diagnostic_callers':callers,'producer_entry':producer,'producer_stop':producer_end,'producer_calls':calls,'export_entry':export,'other_flag_writer':writer,'other_flag_counter':writer_counter,'native_cases':0 if args.inspect else 107,'cpu_cases':0 if args.inspect else 42,'hardware_executed':False,'runtime_input_reachability_verified':False}
        suffix='.inspect'if args.inspect else ''
        (ROOT/f'data/re/m73_327_downstream/{sw}{suffix}.json').write_text(json.dumps(report,indent=2)+'\n')
        print(sw,'inspect only'if args.inspect else '107 native +42 CPU passed')


if __name__=='__main__':main()
