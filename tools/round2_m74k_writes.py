"""Bounded static CFG inventory of the four DK1-intervening CALLS."""
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
HEADLESS = '/opt/homebrew/Cellar/ghidra/12.1.4/libexec/support/analyzeHeadless'
OUT = ROOT / 'data/re/round2_m74k'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for software, roots in [('I428RF09', [0x4b2be, 0x3c296, 0x30924]),
                            ('I429RF02', [0x4b26a, 0x3c242, 0x30924])]:
        data = (ROOT / 'images/stock_public_c166' / (software + '.bin')).read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        command = [HEADLESS, str(ROOT / 'ghidra_work/M74K_followup'), 'audit',
                   '-process', software + '.bin', '-readOnly', '-noanalysis',
                   '-scriptPath', str(ROOT / 'tools/ghidra'),
                   '-postScript', 'VerifyImage.java', str(len(data)), sha,
                   '-postScript', 'Round2M74kWrites.java', *map(hex, roots)]
        run = subprocess.run(command, capture_output=True, text=True, timeout=240)
        output = run.stdout + run.stderr
        if run.returncode or 'ERROR' in output or 'DONE instructions=' not in output:
            raise RuntimeError(output[-6000:])
        lines = [line.split('.java> ', 1)[1].split(' (GhidraScript)', 1)[0].rstrip()
                 for line in output.splitlines() if 'Round2M74kWrites.java> ' in line]
        count = 0
        instructions = {}
        for line in lines:
            match = re.match(r'INS ([0-9a-f]+) ([0-9a-f]+) ', line)
            if match:
                offset = int(match[1], 16)
                code = bytes.fromhex(match[2])
                assert data[offset:offset + len(code)] == code
                instructions[offset] = line.split(' ', 3)[3]
                count += 1
        (OUT / (software + '.txt')).write_text('\n'.join(lines) + '\n')
        result = {'sha256': sha, 'roots': [hex(a) for a in roots], 'instructions_checked': count,
                  'scope': 'static reachable CFG inventory; no runtime execution',
                  'stores': [line for line in lines if line.startswith('STORE ')],
                  'memory_outputs': [line for line in lines if line.startswith('MEMOUT ')],
                  'calls': [line for line in lines if line.startswith('CALL ')],
                  'computed': [line for line in lines if line.startswith('COMPUTED ')],
                  'hardware_executed': False}
        # Pcode STORE uses temporary address expressions even for direct SFR
        # operands. Resolve these four sites from their verified instructions.
        assert not result['calls'] and not result['computed']
        allowed = {'mov 0xfe0c,r15', 'mov 0xfe0e,r14', 'add 0xfe0e,r14',
                   'add 0xfe0e,r13', 'addc 0xfe0c,r13', 'addc 0xfe0c,r10'}
        writes = []
        for line in result['stores']:
            address = int(line.split()[1], 16)
            assert instructions[address] in allowed, instructions[address]
            writes.append({'instruction': hex(address), 'operation': instructions[address]})
        assert len(writes) == 4
        for line in result['memory_outputs']:
            target = int(re.search(r'\(ram, (0x[0-9a-f]+),', line)[1], 16)
            assert target in (0xfe0c, 0xfe0e, 0xff0e)
        result['resolved_explicit_stores'] = writes
        result['body_memory_write_set'] = ['0xfe0c', '0xfe0e', '0xff0e']
        result['body_writes_F4068'] = False
        result['interrupt_writers_excluded'] = False
        (OUT / (software + '.json')).write_text(json.dumps(result, indent=2) + '\n')
        print(software, count, 'instructions', len(result['stores']), 'STORE', flush=True)


if __name__ == '__main__':
    main()
