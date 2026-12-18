"""Reproduce native representative CRC proof and independent audit of 30 guarded M73 Bosch-line profiles."""
import hashlib
import csv
import m73_bosch_checksum_candidate as candidate
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = 'be44fee171178b685f8ea9f9d909875f52f68ac73ae74cd0d97136aa7a1cd246'
RANGES = [(0x8a554, 145)]

def native_table_crc(data, end, table):
    value = 0xffffffff
    for offset in range(end):
        byte = 0 if 0x8000 <= offset < 0x18000 else data[offset]
        value = ((value << 8) ^ table[((value >> 24) ^ byte) & 255]) & 0xffffffff
    return value


def audit_all():
    root = ROOT/'images/stock_public_c166'
    reports = []
    regressions = 0
    prefix = bytes.fromhex('f04ad08af048f0597c85')
    reference = (root/'I373DB04.bin').read_bytes()[0x8a554:0x8a58c]
    for row in csv.DictReader((root/'inventory.csv').open()):
        if row['family'] != 'М73 бош. линия':
            continue
        data = (root/row['file']).read_bytes()
        assert len(data) == 0x90000 and hashlib.sha256(data).hexdigest() == row['sha256']
        hits = [match.start() for match in re.finditer(re.escape(prefix), data)]
        assert len(hits) == 1
        updater = hits[0]
        normalized = bytearray(data[updater:updater+0x38])
        normalized[0x22:0x24] = reference[0x22:0x24]
        assert normalized == reference
        field = struct.unpack_from('<H',data,updater+0x3a)[0] | struct.unpack_from('<H',data,updater+0x3e)[0]<<16
        table_address = struct.unpack_from('<H',data,updater+0x22)[0] | struct.unpack_from('<H',data,updater+0x28)[0]<<16
        assert 0x80000 < field < len(data)-4
        table = struct.unpack_from('<256I',data,table_address)
        assert table == candidate.TABLE
        # The field-length helper explicitly subtracts 70000; this does not classify
        # every address between 70000 and the field as calibration data.
        start = struct.unpack_from('<H',data,updater+0x4a)[0] | struct.unpack_from('<H',data,updater+0x4e)[0]<<16
        assert start in (0x70000,0x80000)
        length_helper = bytearray(data[updater+0x40:updater+0x5e]); length_helper[14:16] = bytes([7,0])
        assert length_helper == bytes.fromhex('f084f09508841890e6f40000e6f50700f064f07520863097f048f059db00')
        assert data[updater+0x5e:updater+0x66] == data[updater+0x38:updater+0x40]
        assert bytes.fromhex('26f47bdd36f504c7') in data[updater:updater+0x19c]
        assert bytes.fromhex('f04ef05f26f4008038508d08f04ef05f26f4008038519d02e00a0d03dc0fa98ed08a') in data[updater:updater+0x19c]
        calculated = (native_table_crc(data,field,table)^0xffffffff).to_bytes(4,'big')
        residue = native_table_crc(data,field+4,table)
        assert data[field:field+4] == calculated and residue == 0xc704dd7b
        profile = candidate.params(data)
        assert profile.field == field and profile.updater == updater and profile.table == table_address
        assert candidate.verify(data) == () and candidate.repair(data) == data
        regressions += 1
        changed = bytearray(data); changed[0x72962] ^= 1
        assert candidate.verify(changed)
        golden = changed.copy()
        golden[field:field+4] = (native_table_crc(changed,field,table)^0xffffffff).to_bytes(4,'big')
        before = changed.copy()
        assert candidate.repair(changed) == bytes(golden) and changed == before
        regressions += 1
        broken = bytearray(data); broken[field] ^= 1
        assert candidate.verify(broken) and candidate.repair(broken) == data
        regressions += 1
        reports.append(dict(file=row['file'],sha256=row['sha256'],size=len(data),
                            updater=hex(updater),field=hex(field),table=hex(table_address),
                            stored=data[field:field+4].hex(),calculated=calculated.hex(),residue=hex(residue),
                            code_sha256=profile.code_sha256,protected_sha256=profile.protected_sha256,
                            getlen_subtraction_base=hex(start), actual_crc_start=0, actual_crc_end=hex(field+3),
                            protected_ranges=[['0','0x6ffff'],[hex(updater),hex(updater+0x19b)],[hex(field+4),'0x8ffff']],
                            semantic_edit_window_established=False,
                            full_boot_checksum_verified=False,native_updater_executed=row['file']=='I373DB04.bin'))
    assert len(reports) == 30
    data = (root/'I373DB04.bin').read_bytes()
    profile = candidate.params(data)
    unknown = [data[:-1],data+b'\0']
    for offset in [0,0x8000,0x17fff,0x30088,0x8a554,profile.updater+0x38,profile.field+4,profile.identifier_offset]:
        changed=bytearray(data);changed[offset]^=1;unknown.append(changed)
    for changed in unknown:
        before=bytes(changed)
        try:
            candidate.repair(changed)
        except candidate.UnsupportedProfile:
            pass
        else:
            raise AssertionError('candidate accepted changed protected/unknown profile')
        assert bytes(changed)==before
        regressions += 1
    return reports, regressions


def main():
    image = ROOT/'images/stock_public_c166/I373DB04.bin'
    data = image.read_bytes()
    assert len(data) == 589824 and hashlib.sha256(data).hexdigest() == SHA
    profiles, regressions = audit_all()
    with tempfile.TemporaryDirectory(prefix='m73-bosch-crc-') as temporary:
        command = ['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless', temporary,
                   'audit', '-import', str(image), '-readOnly', '-loader', 'BinaryLoader',
                   '-loader-baseAddr', '0', '-processor', 'C166:LE:16:default',
                   '-noanalysis', '-scriptPath', str(ROOT/'tools/ghidra')+';'+str(ROOT/'data/re/m73_bosch_checksum'), '-postScript', 'ProbeMoveFlags.java', '-postScript', 'ProbeM73BoschChecksum.java', '-postScript', 'ListAt.java']
        for address, count in RANGES:
            command += [hex(address), str(count)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=300)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and 'ERROR' not in output and 'STOP:' not in output and 'RESULT 2048/2048 CRC byte cases; 32/32 buffers; 7/7 masks; 4/4 native phase initializations;' in output, '\n'.join(line for line in output.splitlines() if any(k in line for k in ('ERROR','Exception','RESULT','mismatch','ProbeM73BoschChecksum.java:')))[-5000:]
    observations = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip()
                    for line in output.splitlines() if '.java> ' in line]
    decoded = 0
    for line in observations:
        match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', line)
        if match:
            address = int(match[1], 16)
            raw = bytes.fromhex(match[2])
            assert data[address:address+len(raw)] == raw
            decoded += 1
    assert decoded == sum(count for _, count in RANGES)
    report = dict(software='I373DB04', sha256=SHA, image_size=len(data), mapping_base=0, observations=observations, decoded_byte_checked=decoded, hardware_executed=False, native_updater_invocations=3760, native_byte_matrix=2048, native_buffers=32, native_masks=7, native_phase_initializations=4, cpu_cases=42, candidate_regressions=regressions, profiles=profiles, application_crc_scope_only=True, product_save_enabled=False)
    target=ROOT/'data/re/m73_bosch_checksum'
    target.mkdir(exist_ok=True)
    (target/'I373DB04.json').write_text(json.dumps(report,indent=2)+'\n')
    print(f'{decoded} lines byte-checked; 30/30 application CRCs; 3760 native updater invocations + 7 masks + 4 phase initializations + 42 CPU; {regressions} candidate cases')

if __name__ == '__main__':
    main()
