"""Execute B120EQ16 native checksum helper against stock, carry/boundary controls and repaired RAM copies; no image-file mutation."""
import hashlib
import importlib.util
import sys
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = 'ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b'
RANGES = [(0x958f0, 116), (0x95400, 80)]

def candidate_regressions(data):
    spec = importlib.util.spec_from_file_location('checksum_797_candidate', ROOT/'tools/797checksum_candidate.py')
    candidate = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = candidate
    spec.loader.exec_module(candidate)
    profile = candidate.params(data)
    assert candidate.verify(data) == () and candidate.repair(data) == data
    count = 2
    golden_combined = bytearray(data)
    mutated_combined = bytearray(data)
    for record in profile.records:
        changed = bytearray(data)
        changed[record.end] ^= 1
        assert [item.index for item in candidate.verify(changed)] == [record.index]
        delta = (changed[record.end] - data[record.end]) * 256
        value = (record.stored + delta) & 0xffffffff
        golden = changed.copy()
        struct.pack_into('<II', golden, record.offset+8, value, value ^ 0xffffffff)
        before = changed.copy()
        assert candidate.repair(changed) == bytes(golden) and changed == before
        mutated_combined[record.end] ^= 1
        golden_combined[record.end] ^= 1
        struct.pack_into('<II', golden_combined, record.offset+8, value, value ^ 0xffffffff)
        count += 1
    assert candidate.repair(mutated_combined) == bytes(golden_combined)
    count += 1
    for record in profile.records:
        broken = bytearray(data)
        broken[record.offset+12] ^= 1
        assert candidate.verify(broken) and candidate.repair(broken) == data
        count += 1
    broken = golden_combined.copy()
    for record in profile.records:
        struct.pack_into('<II', broken, record.offset+8, 0x12345678+record.index, 0xdeadbeef-record.index)
    assert candidate.repair(broken) == bytes(golden_combined)
    count += 1
    rejected = []
    for start, end, digest in candidate.ANCHORS:
        changed = bytearray(data); changed[start] ^= 1; rejected.append(changed)
    for record in profile.records:
        changed = bytearray(data); changed[record.offset] ^= 1; rejected.append(changed)
    changed = bytearray(data); changed[0xb8337] ^= 1; rejected.append(changed)
    changed = bytearray(data); changed[0x1e0:0x1e4] = bytes(4); rejected.append(changed)
    rejected += [data[:-1], data+b'\0']
    for unknown in rejected:
        before = bytes(unknown)
        try:
            candidate.repair(unknown)
        except candidate.UnsupportedProfile:
            pass
        else:
            raise AssertionError('candidate accepted unknown code/layout')
        assert bytes(unknown) == before
        count += 1
    return count


def main():
    image = ROOT/'images/stock_public_797/B120EQ16.bin'
    data = image.read_bytes()
    assert len(data) == 851968 and hashlib.sha256(data).hexdigest() == SHA
    candidate_cases = candidate_regressions(data)
    with tempfile.TemporaryDirectory(prefix='797-native-797-cs-') as temporary:
        command = ['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless', temporary,
                   'audit', '-import', str(image), '-readOnly', '-loader', 'BinaryLoader',
                   '-loader-baseAddr', '0', '-processor', 'C166:LE:16:default',
                   '-noanalysis', '-scriptPath', str(ROOT/'tools/ghidra'), '-postScript', 'ProbeMoveFlags.java', '-postScript', 'Probe797Checksum.java', '-postScript', 'ListAt.java']
        for address, count in RANGES:
            command += [hex(address), str(count)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=600)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and 'ERROR' not in output and 'STOP:' not in output and 'RESULT 352/352 797-checksum-native cases passed' in output and 'RESULT 42/42 move/PSW cases passed' in output, '\n'.join(line for line in output.splitlines() if any(key in line for key in ['ERROR', 'Exception', 'mismatch', 'RESULT', 'Probe797Checksum.java:']))[-6000:]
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
    records = []
    for index in range(48):
        offset = 0xb7800 + index * 16
        start, end, expected, inverse = struct.unpack_from('<4I', data, offset)
        assert 0 <= start <= end < len(data)
        assert start % 2 == 0 and (end + 1 - start) % 4 == 0
        # Independent direct word sum, not the product checksum implementation.
        actual = sum(int.from_bytes(data[at:at+2], 'little')
                     for at in range(start, end+1, 2)) & 0xffffffff
        assert actual == expected and inverse == expected ^ 0xffffffff
        records.append(dict(index=index, descriptor=hex(offset), start=hex(start), end=hex(end),
                            expected=hex(expected), actual=hex(actual), inverse=hex(inverse), matched=True))
    assert struct.unpack_from('<I', data, 0x1e0)[0] != 0
    report = dict(software='B120EQ16', sha256=SHA, image_size=len(data),
                  method='Native helper execution versus independent Java and Python sums; all changes in emulator RAM copies',
                  ranges=[dict(start=hex(address), instructions=count) for address,count in RANGES],
                  decoded_byte_checked=decoded, emulation_executed=True, hardware_executed=False,
                  full_ecu_checksum_solution_established=False,
                  static_algorithm='32-bit unsigned sum of little-endian 16-bit words',
                  algorithm_verified_against_stock_records=True,
                  native_execution_verified=True, native_cases=352, cpu_cases=42,
                  candidate_regression_cases=candidate_cases,
                  case_counts=dict(stock=96, synthetic=108, boundary=4, mutated=48, repaired=48, normalized_repaired=48),
                  rom_guard_exclusions=['0xfe00..0xffff: modeled SFR and CPU context'],
                  ram_guard='0xf0000..0xf7fff whole window',
                  dpp_guard='all four DPP SFRs restored/preserved',
                  top_level_rets_executed=False, hardware_stack_executed=False, table_physical='0xb7800',
                  records=records, observations=observations)
    target = ROOT/'data/re/797_checksum_native'
    target.mkdir(exist_ok=True)
    (target/'checksum_listing.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'{decoded} decoded lines byte-checked; 352 native + 42 CPU + {candidate_cases} candidate cases; 48/48 stock sums and inverses match; no hardware proof')

if __name__ == '__main__':
    main()
