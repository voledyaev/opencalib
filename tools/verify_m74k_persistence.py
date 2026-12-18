"""Verify M74K RAM serialization, write-side sum and read checksum gate; no device emulation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import struct

ROOT = Path(__file__).resolve().parents[1]
SIGNATURES = [
    "200300000300000048003c0020000000",
    "e01ddc49f4e80c00c0eef0fee0090d29e1020d16f0890891d7403d00f4e8380cf08d5c38f2fcf8a1f2fefaa100c8dc5e988ca82cf1620921c06c008cdc42b9e8f08f28f148803de608d1f2f8f8a1f2f7faa10884f0cd5c3c008cdc47a928c02ef0fe48e03dd5",
    "e01de028c4800400fef8f2f9f8a1f2f7faa1dc47f4290c00c02ef0fee0090d29e1020d16f07d5c37f2fcf8a1f2fefaa100c7dc5e987ca82cf1620921c06c007cdc42a9e7f0c90891d7403d00e4ec380cf07f28f148703de608d1f2f7f8a1f2fcfaa10874f0fd5c3f007fdc4ca9e7c0eef0fe48e03dd5"
]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--headless', type=Path, required=True)
    p.add_argument('--project', type=Path, default=ROOT / 'ghidra_work/M74K_followup')
    p.add_argument('--project-name', default='audit')
    p.add_argument('--out', type=Path, default=ROOT / 'data/re/m74k_persistence')
    args = p.parse_args()
    results = {}
    for sw in ('I428RF09', 'I429RF02'):
        data = (ROOT / 'images/stock_public_c166' / (sw + '.bin')).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        locations = []
        for signature in SIGNATURES:
            raw = bytes.fromhex(signature)
            hits = [m.start() for m in re.finditer(re.escape(raw), data) if m.start() % 2 == 0]
            if len(hits) != 1:
                raise ValueError(sw + ': signature not unique')
            locations.append(hits[0])
        base = locations[0]
        records, total, touched = [], 0, set()
        for i in range(1, 100):
            at = base + 8*i
            off, page, size, position = struct.unpack_from('<4H', data, at)
            if size == 0:
                break
            physical = (page << 14) | off
            addresses = set(range(physical, physical+size))
            if page != 0x3c or off+size > 0x4000 or position != total or touched & addresses:
                raise ValueError('unsupported/overlapping block layout')
            touched |= addresses
            records.append({'descriptor': at, 'ram': physical, 'size': size, 'packed_offset': position})
            total += size
        if len(records) != 45 or total != 340:
            raise ValueError('unexpected descriptor count/extent')
        for address, size, position in ((0xf002a, 2, 0x35), (0xf0090, 64, 0x68)):
            if not any(r['ram'] == address and r['size'] == size and r['packed_offset'] == position for r in records):
                raise ValueError('adaptation field mapping changed')
        caller_sig = bytes.fromhex('e02ce6fd') + (base & 0x3fff).to_bytes(2, 'little') + bytes.fromhex('e6fe0e00da03')
        callers = [m.start() for m in re.finditer(re.escape(caller_sig), data) if m.start() % 2 == 0]
        if len(callers) != 1:
            raise ValueError('descriptor caller not unique')
        caller = callers[0]
        generic = (data[caller+11] << 16) | int.from_bytes(data[caller+12:caller+14], 'little')
        io_boundary = generic + 0x3a6
        if (data[io_boundary:io_boundary+8] != bytes.fromhex('f07ff0c6f0d7da03')
                or data[io_boundary+18:io_boundary+26] != bytes.fromhex('f0f7f0c6f0d7da03')):
            raise ValueError('write/readback boundary changed')
        write_target = (data[io_boundary+7] << 16) | int.from_bytes(data[io_boundary+8:io_boundary+10], 'little')
        readback_target = (data[io_boundary+25] << 16) | int.from_bytes(data[io_boundary+26:io_boundary+28], 'little')
        for address, signature in (
            (generic+0x3c8, 'c02cd7403c00f4ec3a0f00c0f44c120041e42d04'),
            (generic+0x42e, 'f4e0080029e1e4e00800f4e008002d049af802f0'),
            (caller+0x20, 'e102e10cc0cc5c1cd7403c00d4dc000446fdffff'),
        ):
            expected = bytes.fromhex(signature)
            if data[address:address+len(expected)] != expected:
                raise ValueError('persistence failure branch signature changed')
        reset_call = caller+0x44
        def calls_target(at):
            if data[at] != 0xda:
                raise ValueError('expected CALLS at reset boundary')
            return (data[at+1] << 16) | int.from_bytes(data[at+2:at+4], 'little')
        reset_wrapper = calls_target(reset_call)
        reset_body = calls_target(reset_wrapper)
        if data[reset_wrapper+4:reset_wrapper+6] != bytes.fromhex('db00'):
            raise ValueError('reset wrapper changed')
        wrapper_entry = caller-14
        write_call_signature = bytes.fromhex('e01cda') + bytes([wrapper_entry >> 16]) + (wrapper_entry & 0xffff).to_bytes(2, 'little')
        external_writes = [m.start() for m in re.finditer(re.escape(write_call_signature), data) if m.start() % 2 == 0]
        if len(external_writes) != 1:
            raise ValueError('external mode-1 caller not unique')
        external_write = external_writes[0]
        if data[external_write+6:external_write+18] != bytes.fromhex('d1804f834e83cc0097689797'):
            raise ValueError('power-down boundary changed')
        power_signature = bytes.fromhex('8860e00ce00de112d7403c0075f21000')
        power_entries = [m.start() for m in re.finditer(re.escape(power_signature), data) if m.start() % 2 == 0]
        if len(power_entries) != 1:
            raise ValueError('power path entry not unique')
        power_entry = power_entries[0]
        def callers_of(target):
            raw = bytes([0xda, target >> 16]) + (target & 0xffff).to_bytes(2, 'little')
            return [m.start() for m in re.finditer(re.escape(raw), data) if m.start() % 2 == 0]
        power_callers = callers_of(power_entry)
        if len(power_callers) != 1:
            raise ValueError('power path caller not unique')
        power_wrapper = power_callers[0]-12
        if data[power_wrapper:power_wrapper+12] != bytes.fromhex('d120be88cc00cc00f01cd02c'):
            raise ValueError('power wrapper prefix changed')
        if data[power_callers[0]+4:power_callers[0]+6] != bytes.fromhex('0dff'):
            raise ValueError('expected infinite loop after power path')
        power_wrapper_callers = callers_of(power_wrapper)
        command = [str(args.headless.resolve()), str(args.project.resolve()), args.project_name,
                   '-process', sw + '.bin', '-readOnly', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'ProbeMoveFlags.java',
                   '-postScript', 'ProbePersistenceBuffer.java', *map(hex, locations),
                   '-postScript', 'ProbePersistenceFailures.java',
                   *map(hex, (generic+0x3c8, generic+0x42e, locations[2], caller+0x20)),
                   '-postScript', 'ProbePersistenceReset.java', hex(reset_body),
                   '-postScript', 'ProbePersistenceRecovery.java', *map(hex, (reset_body, reset_wrapper, caller+0x20)),
                   '-postScript', 'ListAt.java']
        for location, count in zip(locations, (0, 38, 43)):
            if count:
                command.extend((hex(location), str(count)))
        command.extend((hex(caller), '7', hex(locations[2]+118), '14', hex(locations[1]-44), '14'))
        command.extend((hex(power_entry), '5', hex(power_wrapper), '7'))
        command.extend((hex(reset_body), '155', hex(reset_wrapper), '2', hex(external_write), '7'))
        command.extend((hex(io_boundary), '16', hex(readback_target), '12',
                        hex(generic+0x3c8), '14', hex(generic+0x42e), '8', hex(caller+0x20), '18'))
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
        output = proc.stdout + proc.stderr
        if (proc.returncode or 'ERROR' in output or 'RESULT 21/21 persistence-buffer cases passed' not in output
                or 'RESULT 114/114 persistence-failure cases passed' not in output
                or 'RESULT 3/3 persistence-reset cases passed' not in output
                or 'RESULT 72/72 persistence-recovery cases passed' not in output
                or 'RESULT 42/42 move/PSW cases passed' not in output):
            raise RuntimeError(sw + ': failed probe\n' + '\n'.join(line for line in output.splitlines()
                               if any(x in line for x in ('ERROR', 'Exception', 'mismatch', '.java>')))[-6000:])
        observations = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip()
                   for line in output.splitlines() if '.java> ' in line]
        for record in observations:
            match = re.match(r'^([0-9a-f]{6})\s+([0-9a-f]+)\s', record)
            if match:
                address = int(match[1], 16)
                raw = bytes.fromhex(match[2])
                if data[address:address + len(raw)] != raw:
                    raise ValueError('listing differs from stock')
        results[sw] = {'software': sw, 'sha256': sha, 'probe_cases': 252,
                       'locations': dict(zip(('descriptor_block', 'unpack', 'pack'), locations)),
                       'caller': caller, 'generic_entry': generic, 'records': records,
                       'device_boundary': {'address': io_boundary, 'write_target': write_target,
                                           'readback_target': readback_target, 'executed': False},
                       'checksum_probe': {'write_sum_entry': locations[2]+118,
                                          'write_sum_stop': locations[2]+156,
                                          'read_gate_entry': locations[1]-44,
                                          'read_gate_stop': locations[1]+102,
                                          'device_read_executed': False,
                                          'read_checksums_injected': True},
                       'external_write_boundary': {'mode_1_setup': external_write,
                                                   'routine_entry': power_entry,
                                                   'wrapper_entry': power_wrapper,
                                                   'wrapper_callers': power_wrapper_callers,
                                                   'power_down': external_write+14, 'executed': False,
                                                   'entry_conditions_verified': False},
                       'recovery_probe': {'entry': caller+0x20, 'stop': caller+0x4c,
                                          'reset_calls_bridged': True, 'device_read_executed': False,
                                          'caller_status_injected': True},
                       'reset_probe': {'entry': reset_body, 'stop': reset_body+0x210,
                                       'wrapper': reset_wrapper, 'hardware_executed': False},
                       'failure_probe': {'readback_entry': generic+0x3c8, 'retry_entry': generic+0x42e,
                                         'caller_scan_entry': caller+0x20, 'reset_call_executed': False,
                                         'readback_bytes_injected': True},
                       'serialized_bytes': total, 'header_words': list(struct.unpack_from('<4H', data, base)),
                       'signatures': SIGNATURES, 'observations': observations}
        print(sw + ': 252/252 passed', flush=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for sw, result in results.items():
        (args.out / (sw + '.json')).write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
