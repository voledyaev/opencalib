"""Offline audit of five additional 797-labelled images. No downloads or image writes.

Checks archive BIN-entry CRC, file identity, markup bytes, native primary checksum,
and exact B120 reference anchors. EEPROM entries are never extracted or read.
"""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from opencalib.checksum_b120 import PROFILES

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    'B120ER16': ('bcdbad206916ee6fef993f2763e3c6a77d77e7aed6bf0c4f1464ae9895c9a06c','f268042d','5d03fad6702e08d4bad9759d3ec9247f4112bc43a4ce59ed4740f099b9419f50',0x958f0),
    'B120ER19': ('d00e77162170c7b9039336cac195adcf77aa5714279c6091df5c755517da22cb','657c67da','4e8c9c67b01410cff92a61f1e423e20a24d66daccd90ae50d6b85601ae4ea066',0x957b0),
    'B122HR01': ('f9d65298e38d0cbd451691a07c8fc83895f3230cfc61babee3ca4440c8f18ca1','dd916800','6da8344dd0763ac147214f9f87dab33eab0e85d6d496de4a02f823099954d308',0x957b0),
    'B126ER02': ('b26b6b2f08382bafa0e13bff70d709df165407b86a91ec4e19c58559db6c0b81','124de589','e8903e88b196e9631a13cb38c32a99e657ae4e45e7316a87571ef7bfd29a44b2',0x95684),
    'B126ES01': ('218580fdb018574cf4b87fe98631281c810c25d4e2b727b7f048adaa5bc563cb','492300d0','52850e6442738fea12cab7c1bee426afafc990a63b9233aaf1e0370037a155e6',0x95684),
}
REFERENCE_ANCHORS = (
    (0x958f0,0x9594a),(0x9594a,0x95a38),(0x954b4,0x95514),(0x95554,0x9568a),
)


def archive_check(sw, data, crc, archive_sha):
    import zlib
    archive=ROOT/'images/stock_public_797/_archives'/(sw.lower()+'.rar')
    assert hashlib.sha256(archive.read_bytes()).hexdigest()==archive_sha
    listing=subprocess.run(['7zz','l','-slt',str(archive)],capture_output=True,text=True,check=True).stdout
    entries=[]
    for block in listing.split('\n\n'):
        item=dict(line.split(' = ',1) for line in block.splitlines() if ' = ' in line)
        if item.get('Path','').lower().endswith('.bin') and 'CRC' in item:
            entries.append(item)
    assert len(entries)==1 and int(entries[0]['Size'])==len(data)
    assert entries[0]['CRC'].lower()==crc and zlib.crc32(data)==int(crc,16)
    return dict(archive_sha256=archive_sha,bin_entry_crc32=crc,bin_entry_crc32_matches=True,
                eeprom_read_or_extracted_by_audit=False)


def main():
    reference=(ROOT/'images/stock_public_797/B120EQ16.bin').read_bytes()
    assert hashlib.sha256(reference).hexdigest()=='ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b'
    db=json.loads((ROOT/'data/markup.json').read_text())
    target=ROOT/'data/re/797_additional';target.mkdir(exist_ok=True)
    reports=[];guards=[]
    for sw,(sha,crc,archive_sha,entry) in IMAGES.items():
        path=ROOT/'images/stock_public_797'/(sw+'.bin');data=path.read_bytes()
        assert len(data)==0xd0000 and hashlib.sha256(data).hexdigest()==sha
        assert data[0xb8337:0xb833f]==sw.encode('ascii')
        assert data[0x258:0x268]==reference[0x258:0x268]
        integrity=archive_check(sw,data,crc,archive_sha)
        functions={}
        for name,function in db[sw]['functions'].items():
            edits=function.get('edits',[]);bad=[]
            for edit in edits:
                address=edit['addr']
                actual=data[address] if 0<=address<len(data) else None
                if actual!=edit['stock']:
                    bad.append(dict(address=hex(address),expected=edit['stock'],actual=actual))
            functions[name]=dict(total=len(edits),matched=len(edits)-len(bad),mismatches=bad,
                                 target_effect_verified=False)
        native=data[entry:entry+0x5a]
        normalized=bytearray(native)
        for offset in [2,6,10,14,18,0x46,0x4a,0x4e,0x56]:
            normalized[offset:offset+2]=reference[0x958f0+offset:0x958f0+offset+2]
        assert normalized==reference[0x958f0:0x9594a]
        accumulator=struct.unpack_from('<H',native,2)[0]
        pointer=struct.unpack_from('<H',native,10)[0]
        count=struct.unpack_from('<H',native,18)[0]
        assert struct.unpack_from('<H',native,6)[0]==accumulator+2
        assert struct.unpack_from('<H',native,14)[0]==pointer+2
        assert struct.unpack_from('<H',native,0x46)[0]==accumulator
        assert struct.unpack_from('<H',native,0x4a)[0]==accumulator+2
        assert struct.unpack_from('<H',native,0x4e)[0]==pointer
        assert struct.unpack_from('<H',native,0x56)[0]==pointer+2
        assert data[entry-0x32a:entry-0x326]==bytes.fromhex('46f43000')
        assert data[entry+0x136:entry+0x13e]==bytes.fromhex('e6f40038e6f52d00')
        assert data[entry+0x146:entry+0x148]==bytes.fromhex('db00')
        records=[];bounds=[]
        for index in range(48):
            offset=0xb7800+16*index
            start,end,stored,inverse=struct.unpack_from('<4I',data,offset)
            assert 0<=start<=end<len(data) and start%2==0 and (end-start+1)%4==0
            assert (start&0x3fff)+(end-start+1)<=0x4000
            value=sum(word[0] for word in struct.iter_unpack('<H',data[start:end+1]))&0xffffffff
            records.append(dict(index=index,start=hex(start),end=hex(end),stored=hex(stored),
                                calculated=hex(value),delta=hex((value-stored)&0xffffffff),
                                inverse_matches=inverse==stored^0xffffffff,matched=value==stored))
            bounds.append((start,end))
        assert all(record['inverse_matches'] for record in records)
        matched=sum(record['matched'] for record in records)
        new_anchors=[(entry,entry+0x5a),(entry+0x5a,entry+0x148),
                     (entry-0x43c,entry-0x3dc),(entry-0x39c,entry-0x266)]
        exact_reference=[];profile_anchors=[]
        for (old_start,old_end),(start,end) in zip(REFERENCE_ANCHORS,new_anchors):
            exact_reference.append(dict(start=hex(old_start),end_exclusive=hex(old_end),
                                        matches_at_original_address=data[old_start:old_end]==reference[old_start:old_end],
                                        matches_at_relocated_address=data[start:end]==reference[old_start:old_end]))
            profile_anchors.append(dict(start=hex(start),end_exclusive=hex(end),sha256=hashlib.sha256(data[start:end]).hexdigest()))
        ranges=[(entry,116),(entry-0x4a0,200)]
        with tempfile.TemporaryDirectory(prefix='797-additional-') as project:
            command=['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless',project,'audit','-import',str(path),
                     '-readOnly','-loader','BinaryLoader','-loader-baseAddr','0','-processor','C166:LE:16:default','-noanalysis',
                     '-scriptPath',str(ROOT/'tools/ghidra')+';'+str(target),
                     '-postScript','Gate797Additional.java',hex(entry-0x4a0),
                     '-postScript','Probe797Additional.java',hex(entry),hex(accumulator),hex(pointer),hex(count),
                     '-postScript','ListAt.java']
            for start,size in ranges:command += [hex(start),str(size)]
            result=subprocess.run(command,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        expected=f'RESULT 100/100 native-primary cases passed; stock matches={matched*2} mismatches={(48-matched)*2}'
        if result.returncode or 'ERROR' in output or 'STOP:' in output or expected not in output or 'RESULT 4/4 primary-entry gates passed' not in output:
            raise RuntimeError('\n'.join(line for line in output.splitlines() if any(x in line for x in ['ERROR','Exception','RESULT','mismatch','Probe797Additional.java:']))[-5000:])
        observations=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
        decoded=0
        for line in observations:
            item=re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if item:
                address=int(item[1],16);raw=bytes.fromhex(item[2]);assert data[address:address+len(raw)]==raw;decoded+=1
        assert decoded==sum(size for start,size in ranges)
        report=dict(software=sw,size=len(data),sha256=sha,archive_integrity=integrity,
                    functions=functions,identifier_offset='0xb8337',reference_B120_anchors=exact_reference,
                    profile_anchors=profile_anchors,native_primary_entry=hex(entry),native_primary_cases=100,
                    native_emulation_executed=True,final_rets_and_hardware_stack_executed=False,
                    ram_operands=dict(accumulator=hex(accumulator),pointer=hex(pointer),count=hex(count)),
                    native_helper_shape_matches_reference_after_RAM_relocation=True,
                    startup_dpp_bytes_match_B120_reference=True,
                    native_entry_gate_cases=4,
                    caller_gate=dict(logical_byte='0x0341',bypass_value='0x55',
                                     startup_dpp0='0x2e',startup_mapped_file='0xb8341',
                                     stock_value=hex(data[0xb8341]),runtime_dpp_context_verified=False),
                    primary_table='0xb7800',table_records=records,table_matches=matched,
                    gate_count_instruction=hex(entry-0x32a),decoded_byte_checked=decoded,
                    trust_flags_modified=False,product_save_enabled=sw in PROFILES,hardware_executed=False,
                    secondary_EXTPlike_helpers=[hex(match.start()-0x28) for match in re.finditer(re.escape(bytes.fromhex('081f1820081f1820')),data) if data[match.start()-2:match.start()]==bytes.fromhex('dc74')],
                    observations=observations)
        (target/(sw+'.json')).write_text(json.dumps(report,indent=2)+'\n')
        reports.append(report)
        if matched==48:
            guards.append(dict(software=sw,size=len(data),identifier_offset='0xb8337',anchors=profile_anchors,
                               bounds=[dict(start=hex(a),end=hex(z)) for a,z in bounds],
                               bounds_sha256=hashlib.sha256(b''.join(struct.pack('<II',a,z) for a,z in bounds)).hexdigest(),
                               native_primary_cases=100,native_entry_gate_cases=4,
                               caller_gate_logical='0x0341',bypass_value='0x55',
                               startup_dpp0='0x2e',runtime_dpp_context_verified=False,
                               hardware_executed=False,production_review_required=sw not in PROFILES))
        print(f'{sw}: markup {sum(f["matched"] for f in functions.values())}/{sum(f["total"] for f in functions.values())}; table {matched}/48; native 100/100',flush=True)
    (target/'profile_guards.json').write_text(json.dumps(guards,indent=2)+'\n')
    (target/'summary.json').write_text(json.dumps([dict(software=r['software'],sha256=r['sha256'],table_matches=r['table_matches'],native_cases=r['native_primary_cases'],markup_matched=sum(f['matched'] for f in r['functions'].values()),markup_total=sum(f['total'] for f in r['functions'].values()),product_save_enabled=r['product_save_enabled']) for r in reports],indent=2)+'\n')

if __name__=='__main__':
    main()
