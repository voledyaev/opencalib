"""B103EQ09 native checksum/table mapping audit; no emulation or image mutation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import struct
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SHA = '15cd409aab872cda11d923cb267cebf3a7d8de18bee3eaf198684ebd4fcfa623'
RANGES = [(0x87020a, 114), (0x87000a, 143), (0x82e56e, 3)]

def external_word_sum(data, span):
    return sum(word for word, in struct.iter_unpack('<H', data[span])) & 0xffffffff


def compare_external_images(folder):
    """Compare the two reviewed ROMs using only bytes present in each file."""
    hashes = {
        'B103EQ09': SHA,
        'B1C02Q05': '7e5fadec726df8cc1164600cc3dcaa545dd2f383ec4a3f1b84efcbeb2268c831',
    }
    by_hash = {}
    files = 0
    for path in folder.rglob('*'):
        if path.suffix.lower() not in ('.bin', '.hex') or not path.is_file():
            continue
        if path.stat().st_size == 0x80000:
            data = path.read_bytes()
            by_hash[hashlib.sha256(data).hexdigest()] = path
            files += 1
    missing = [sw for sw, digest in hashes.items() if digest not in by_hash]
    if missing:
        raise ValueError(f"reviewed 512 KiB image missing: {', '.join(missing)}")
    base = 0x800000
    reference = by_hash[hashes['B103EQ09']].read_bytes()
    candidate = by_hash[hashes['B1C02Q05']].read_bytes()
    print(f'{files} files of 512 KiB, {len(by_hash)} distinct SHA-256')
    matched = 0
    covered = 0
    for index in range(34):
        offset = 0x1fc00 + index * 16
        left = struct.unpack_from('<4I', reference, offset)
        right = struct.unpack_from('<4I', candidate, offset)
        if left[:2] != right[:2] or any(r[2] ^ r[3] != 0xffffffff for r in (left, right)):
            raise ValueError(f'geometry or inverse mismatch at record {index}')
        start, end, stored, _ = right
        if index < 2:
            if (start, end) != (index * 0x4000, index * 0x4000 + 0x3fff):
                raise ValueError(f'unexpected internal range at record {index}')
            print(f'{index}: internal bytes unavailable; stored equal={left[2] == stored}')
            continue
        if not base <= start <= end < base + len(candidate):
            raise ValueError(f'external range outside file at record {index}')
        span = slice(start - base, end - base + 1)
        if external_word_sum(reference, span) != left[2]:
            raise ValueError(f'reference checksum mismatch at record {index}')
        actual = external_word_sum(candidate, span)
        covered += end - start + 1
        if actual != stored:
            alternatives = sum(external_word_sum(path.read_bytes(), span) == stored
                               for path in by_hash.values())
            print(f'{index}: stored={stored:08X} calculated={actual:08X} '
                  f'corpus ranges with stored sum={alternatives}')
        else:
            matched += 1
            if left[2] == stored and reference[span] != candidate[span]:
                changes = sum(a != b for a, b in zip(reference[span], candidate[span]))
                print(f'{index}: equal sums with {changes} different bytes')
    print(f'B1C02Q05 external matches {matched}/32; {covered} covered bytes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compare-external', metavar='IMAGE_DIR', type=Path,
                        help='compare external ranges of B103EQ09 and B1C02Q05 without Ghidra')
    args = parser.parse_args()
    if args.compare_external is not None:
        try:
            compare_external_images(args.compare_external)
        except (OSError, ValueError) as exc:
            parser.exit(1, f'{exc}\n')
        return
    image = ROOT/'images/stock_public_797/B103EQ09.bin'
    data = image.read_bytes()
    assert len(data) == 524288 and hashlib.sha256(data).hexdigest() == SHA
    with tempfile.TemporaryDirectory(prefix='round2-797-cs-') as temporary:
        command = ['/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless', temporary,
                   'audit', '-import', str(image), '-readOnly', '-loader', 'BinaryLoader',
                   '-loader-baseAddr', '0x800000', '-processor', 'C166:LE:16:default',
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
            address = int(match[1], 16) - 0x800000
            raw = bytes.fromhex(match[2])
            assert data[address:address+len(raw)] == raw
            decoded += 1
    assert decoded == sum(count for _, count in RANGES)
    records = []
    covered = bytearray(len(data))
    for index in range(34):
        offset = 0x1fc00 + 16*index
        start, end, stored, inverse = struct.unpack_from('<4I', data, offset)
        assert inverse == stored ^ 0xffffffff
        actual = None
        if 0x800000 <= start <= end < 0x880000:
            assert start % 2 == 0 and (end-start+1)%4 == 0
            actual = sum(int.from_bytes(data[p:p+2], 'little') for p in range(start-0x800000,end-0x800000+1,2)) & 0xffffffff
            assert actual == stored
            covered[start-0x800000:end-0x800000+1] = bytes([1])*(end-start+1)
        else:
            assert index in (0,1) and (start,end) == ((0,0x3fff),(0x4000,0x7fff))[index]
        records.append(dict(index=index, descriptor_file=hex(offset), start_physical=hex(start), end_physical=hex(end), stored=hex(stored), inverse=hex(inverse), actual=hex(actual) if actual is not None else None, status='matched' if actual is not None else 'missing physical bytes; no assumption'))
    gaps = []
    for match in re.finditer(b'\0+', bytes(covered)):
        gaps.append(dict(start_file=hex(match.start()), end_file=hex(match.end()-1)))
    report = dict(software='B103EQ09', sha256=SHA, image_size=len(data),
                  mapping_base='0x800000', mapping_status='32 checksum records match physical-address minus base mapping',
                  native_helper='0x87020a..0x870258', table_physical='0x81fc00', table_file='0x1fc00',
                  algorithm_static='u32 sum of little-endian u16 words via EXTP',
                  records=records, external_records_matched=32, missing_physical_regions=['0..0x7fff'],
                  full_checksum_verified=False, external_uncovered_file_ranges=gaps,
                  decoded_byte_checked=decoded, emulation_executed=False, hardware_executed=False,
                  observations=observations)
    target = ROOT/'data/re/b103_checksum'
    target.mkdir(exist_ok=True)
    (target/'B103EQ09.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'{decoded} decoded lines byte-checked; 32 external sums match; 2 records need missing physical 0..7FFF')

if __name__ == '__main__':
    main()
