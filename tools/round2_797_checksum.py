"""Bounded native-code checksum reconnaissance; no image mutation or emulation."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = 'ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b'
RANGES = [(0x958f0, 116), (0x95400, 80)]

def main():
    image = ROOT/'images/stock_public_797/B120EQ16.bin'
    data = image.read_bytes()
    assert len(data) == 851968 and hashlib.sha256(data).hexdigest() == SHA
    with tempfile.TemporaryDirectory(prefix='round2-797-cs-') as temporary:
        command = ['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless', temporary,
                   'audit', '-import', str(image), '-readOnly', '-loader', 'BinaryLoader',
                   '-loader-baseAddr', '0', '-processor', 'C166:LE:16:default',
                   '-noanalysis', '-scriptPath', str(ROOT/'tools/ghidra'), '-postScript', 'ListAt.java']
        for address, count in RANGES:
            command += [hex(address), str(count)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=150)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and 'ERROR' not in output and 'STOP:' not in output, output[-3000:]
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
                  method='Native listings for 958F0 and table-source chain only',
                  ranges=[dict(start=hex(address), instructions=count) for address,count in RANGES],
                  decoded_byte_checked=decoded, emulation_executed=False, hardware_executed=False,
                  full_ecu_checksum_solution_established=False,
                  static_algorithm='32-bit unsigned sum of little-endian 16-bit words',
                  algorithm_verified_against_stock_records=True,
                  native_execution_verified=False, table_physical='0xb7800',
                  records=records, observations=observations)
    target = ROOT/'data/re/round2_797'
    target.mkdir(exist_ok=True)
    (target/'checksum_listing.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'{decoded} decoded lines byte-checked; 48/48 stock sums and inverses match; no native execution/hardware proof')

if __name__ == '__main__':
    main()
