"""Bounded boot checksum investigation; application CRC is not replayed."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data/re/m73_bosch_boot'
GH='/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    for sw in ['I373DB04','A308DA01']:
        path=ROOT/'images/stock_public_c166'/f'{sw}.bin';data=path.read_bytes();sha=hashlib.sha256(data).hexdigest()
        previous=json.loads((ROOT/'data/re/m73_bosch_checksum/I373DB04.json').read_text())
        reference=next(item for item in previous['profiles'] if item['file']==sw+'.bin')
        assert reference['sha256']==sha
        if sw=='A308DA01':
            table=[]
            for value in range(256):
                crc=value
                for _ in range(8):crc=(crc>>1)^(0xedb88320 if crc&1 else 0)
                table.append(crc)
            assert data[0xd2c:0x112c]==b''.join(value.to_bytes(4,'little') for value in table)
        extra=[] if sw=='A308DA01' else ['0x6ff5e']
        reset=(data[1]<<16)|int.from_bytes(data[2:4],'little')
        listing=[hex(reset),'100','0x4250','45']+(['0xc20','94','0x368','38'] if sw=='A308DA01' else ['0x8d40e','140','0x6ff5e','65','0x6fde2','80','0x8c4ca','45','0x8a6f0','160','0x8a866','90','0x18024','100'])
        with tempfile.TemporaryDirectory(prefix='opencalib-m73-boot-') as project:
            cmd=[GH,project,'audit','-import',str(path),'-readOnly','-loader','BinaryLoader','-loader-baseAddr','0x0','-processor','C166:LE:16:default','-noanalysis','-scriptPath',str(OUT)+';'+str(ROOT/'tools/ghidra'),'-postScript','VerifyImage.java',str(len(data)),sha,'-postScript','ProbeM73BoschBoot.java',*extra,'-postScript','ProbeMoveFlags.java','-postScript','ProbeM73BoschBoot.java','query' if sw=='A308DA01' else 'ram','-postScript','ListAt.java',*listing]
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=300)
        output=result.stdout+result.stderr
        if result.returncode or 'ERROR' in output:raise RuntimeError('\n'.join(line for line in output.splitlines() if any(w in line for w in ['ERROR','Exception','ProbeM73BoschBoot.java>']))[-7000:])
        expected='NATIVE_QUERY cases=6' if sw=='A308DA01' else 'NATIVE_RAM_CRC init=4 sources=4 tails=4'
        if expected not in output or '42/42 move/PSW' not in output:raise RuntimeError(output[-7000:])
        records=[line.split('.java> ',1)[1].split(' (GhidraScript)',1)[0].rstrip() for line in output.splitlines() if '.java> ' in line]
        count=0
        for line in records:
            match=re.match(r'^(?:INS )?([0-9a-f]{6})\s+([0-9a-f]+)\s',line)
            if match:
                at=int(match[1],16);code=bytes.fromhex(match[2]);assert data[at:at+len(code)]==code;count+=1
        (OUT/f'{sw}_inventory.txt').write_text('\n'.join(records)+'\n')
        (OUT/f'{sw}.json').write_text(json.dumps({'sha256':sha,'listing_rows_checked':count,'records':records,'native_cases':6 if sw=='A308DA01' else 12,'application_byte_updater_replayed':False,
            'additional_persistent_boot_checksum_established':False,'measured_crc_path_requires_missing_ROM':False,
            'audit_scope':'bounded boot/direct startup CFG; outside_audit is not missing ROM',
            'hardware_executed':False},indent=2)+'\n')
        print(sw,count,'listing rows',flush=True)


if __name__=='__main__':main()
