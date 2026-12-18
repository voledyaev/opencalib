"""Read-only audit of existing recipes through the production editor/save path.

Byte agreement, exact output scope and checksum validity do not establish
that a recipe has its advertised effect on an ECU. Temporary images are deleted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from opencalib import checksum, core, markup

REASONS = json.loads(Path(__file__).with_name('report_text.json').read_text(encoding='utf-8'))['diagnostics']


def audit(path):
    original = path.read_bytes()
    identity = core.Firmware(original)
    if identity.sw_id != path.stem:
        raise ValueError('image identity does not match requested software')
    if not identity.verify_checksum():
        raise ValueError('input checksum is not valid')
    results = {}
    for key, function in markup.functions(identity.sw_id).items():
        fw = core.Firmware(original)
        if function.get('error'):
            try:
                fw.plan(key)
            except KeyError:
                if bytes(fw.data) != original or fw.log:
                    raise AssertionError('blocked plan changed image/log')
            else:
                raise AssertionError('blocked recipe was accepted')
            reason = function['error']
            results[key] = {'status': 'blocked', 'reason': REASONS.get(reason, reason)}
            continue
        edits = fw.plan(key)
        if not edits:
            raise ValueError('empty recipe: ' + key)
        targets = {}
        for edit in edits:
            if edit.addr in targets and targets[edit.addr] != edit.value:
                raise ValueError('conflicting recipe edits')
            targets[edit.addr] = edit.value
        expected = bytearray(original)
        for address, value in targets.items():
            expected[address] = value
        fw.apply(edits)
        if fw.data != expected:
            raise AssertionError('apply changed unexpected bytes')
        # Apply the recipe to an image with one deliberate mismatch: it must
        # reject every edit, including edits before the mismatching position.
        damaged = bytearray(original)
        damaged[edits[-1].addr] ^= 1
        rejected = core.Firmware(damaged)
        try:
            rejected.apply(edits)
        except core.ApplyError:
            if rejected.data != damaged or rejected.log:
                raise AssertionError('failed recipe was partially applied')
        else:
            raise AssertionError('mismatch was accepted')
        params = checksum.find_params(original)
        checksum.fix(expected, params)
        with tempfile.TemporaryDirectory(prefix='opencalib-audit-') as folder:
            output = Path(folder) / 'modified.bin'
            fw.save(str(output))
            saved = output.read_bytes()
            reopened = core.Firmware.load(str(output))
            if saved != expected or not reopened.verify_checksum() or reopened.sw_id != identity.sw_id:
                raise AssertionError('saved output differs or checksum/identity invalid')
        changed = {i for i, (a, b) in enumerate(zip(original, saved)) if a != b}
        if len(saved) != len(original) or changed - set(targets) - set(params.pos):
            raise AssertionError('saved output changed unrelated bytes/size')
        if path.read_bytes() != original:
            raise AssertionError('input file was modified')
        results[key] = {'status': 'byte_pipeline_passed', 'edits': len(edits),
                        'changed_bytes': len(changed), 'output_sha256': hashlib.sha256(saved).hexdigest(),
                        'mismatch_rejected_atomically': True, 'saved_checksum_valid': True,
                        'ecu_functional_effect_verified': False}
    return {'software': identity.sw_id, 'sha256': hashlib.sha256(original).hexdigest(),
            'stock_checksum_valid': True, 'functions': results, 'hardware_executed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    software = ['I428RF09', 'I429RF02'] + [f'{v}303{s}' for v in 'IA' for s in ('CD04', 'CE05', 'CF06')]
    results = [audit(args.images / (sw + '.bin')) for sw in software]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({'scope': 'byte pipeline only; no ECU functional certification',
                                   'images': results}, indent=2, ensure_ascii=False) + '\n')
    counts = {}
    for result in results:
        for function in result['functions'].values():
            status = function['status']
            counts[status] = counts.get(status, 0) + 1
    print(json.dumps({'images': len(results), 'recipes': counts}))


if __name__ == '__main__':
    main()
