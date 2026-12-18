#!/usr/bin/env python3
"""Bounded read-only format audit; no decoder or inferred payload mapping."""
import argparse
import bz2
from collections import Counter
import hashlib
import json
import lzma
import math
from pathlib import Path
import zlib

LIMIT = 2 * 1024 * 1024


def entropy(data):
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values()) if data else 0


def audit(data):
    # Header offsets are hypotheses, not an established container schema.
    offsets = [0, 16, 20, 24, 28, 32, 36, 40, 48, 64]
    zheaders = [i for i in range(len(data) - 1)
                if data[i] & 15 == 8 and data[i] >> 4 <= 7
                and (data[i] * 256 + data[i + 1]) % 31 == 0]
    signatures = {name: [i for i in range(len(data)) if data.startswith(sig, i)]
                  for name, sig in [('gzip', b'\x1f\x8b\x08'), ('bzip2', b'BZh'),
                                    ('xz', b'\xfd7zXZ\x00'), ('zip', b'PK\x03\x04')]}
    attempts = []
    for mode, starts in [('zlib', zheaders), ('gzip', signatures['gzip']),
                         ('raw_deflate', offsets), ('bzip2', signatures['bzip2']),
                         ('xz', signatures['xz'])]:
        for start in starts:
            record = {'codec': mode, 'offset': start}
            try:
                if mode in ('zlib', 'gzip', 'raw_deflate'):
                    obj = zlib.decompressobj({'zlib': 15, 'gzip': 31, 'raw_deflate': -15}[mode])
                else:
                    obj = bz2.BZ2Decompressor() if mode == 'bzip2' else lzma.LZMADecompressor(memlimit=64 * 1024 * 1024)
                out = obj.decompress(data[start:], max_length=LIMIT)
                record.update(output_length=len(out), eof=obj.eof,
                              unused_length=len(obj.unused_data),
                              complete_stream=bool(obj.eof))
                if obj.eof:
                    record['output_sha256'] = hashlib.sha256(out).hexdigest()
            except (zlib.error, OSError, EOFError, lzma.LZMAError) as exc:
                record['error'] = str(exc)
            attempts.append(record)
    return {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'magic_ascii': data[:16].decode('ascii', errors='replace'),
            'header_u32': [{'offset': i, 'le': int.from_bytes(data[i:i+4], 'little'),
                            'be': int.from_bytes(data[i:i+4], 'big')} for i in range(16, 40, 4)],
            'entropy_bits_per_byte': {str(i): entropy(data[i:]) for i in (0, 36)},
            'zlib_header_candidates': zheaders, 'signatures': signatures,
            'output_cap': LIMIT, 'attempts': attempts,
            'mapping_established': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(audit(args.image.read_bytes()), indent=2) + '\n')


if __name__ == '__main__':
    main()
