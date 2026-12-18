"""Bounded native-code checksum reconnaissance; no image mutation or emulation."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = 'ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b'
RANGES = [(0x2200, 370), (0x40ee0, 40), (0x95500, 145), (0x95ad0, 125), (0x95ce4, 80)]

def main():
    image = ROOT/'images/stock_public_797/B120EQ16.bin'
    data = image.read_bytes()
    assert len(data) == 851968 and hashlib.sha256(data).hexdigest() == SHA
    with tempfile.TemporaryDirectory(prefix='round1-797-cs-') as temporary:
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
    report = dict(software='B120EQ16', sha256=SHA, image_size=len(data),
                  method='Bounded native listings around watchdog sites and CRC-constant candidate; not full code analysis',
                  ranges=[dict(start=hex(address), instructions=count) for address,count in RANGES],
                  decoded_byte_checked=decoded, emulation_executed=False, hardware_executed=False,
                  checksum_algorithm_established=False, observations=observations)
    target = ROOT/'data/re/round1_797'
    target.mkdir(exist_ok=True)
    (target/'checksum_listing.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'{decoded} instructions byte-checked; checksum algorithm remains unestablished')

if __name__ == '__main__':
    main()
