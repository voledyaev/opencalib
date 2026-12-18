"""Exact-factory read-only M73 Bosch tables: 30 snapshots, 26 canonical IDs.

Seven native representatives establish complete indexed helper bodies. Other
snapshots require exact full-body identity and their own guarded table operands.
No purpose/units, writable regions, repair or hardware behavior is inferred.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from opencalib import checksum, checksum_m73_crc  # noqa: E402

EVIDENCE = ROOT / 'data/re/m73_bosch_map_groups'
MANIFEST_SHA256 = '7ac1b5fb2875144b49686d345de8950297838af3b2b1d788745676dd5f51cbf6'


def require(condition, message):
    if not condition:
        raise ValueError('M73 Bosch read-only catalogue: ' + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def u16(data, address):
    return struct.unpack_from('<H', data, address)[0]


def pointer(data, address):
    return u16(data, address) | (u16(data, address + 2) << 16)


def check_guard(data, guard):
    at, size = guard['addr'], guard['size']
    require(0 <= at < at + size <= len(data), 'guard outside image')
    require(digest(data[at:at + size]) == guard['sha256'], f'source guard differs at 0x{at:X}')


def load_manifest(evidence_dir=None):
    folder = Path(evidence_dir) if evidence_dir else EVIDENCE
    raw = (folder / 'manifest.json').read_bytes()
    require(digest(raw) == MANIFEST_SHA256, 'native manifest SHA differs')
    manifest = json.loads(raw)
    require(len(manifest['profiles']) == 30 and len(manifest['canonical_variants']) == 26
            and len(manifest['groups']) == len(manifest['native']) == 7, 'native profile/group scope differs')
    require(manifest['strict_factory_only'] and manifest['read_only']
            and not manifest['hardware_executed'], 'native scope differs')
    require(sum(e['native_cases'] for e in manifest['native']) == 630
            and sum(e['axis_source_control']['cases'] for e in manifest['native']) == 14
            and sum(e['cpu_controls'] for e in manifest['native']) == 294, 'native case scope differs')
    for proof in manifest['native']:
        inventory = (folder / (proof['file'] + '.txt')).read_bytes()
        control = (folder / (proof['file'] + '.control.txt')).read_bytes()
        require(digest(inventory) == proof['inventory_sha256'], 'native inventory SHA differs')
        require(digest(control) == proof['axis_source_control']['inventory_sha256'], 'axis source-control SHA differs')
        require(b'GROUP_NATIVE_DONE cases=90 ' in inventory
                and b'GROUP_AXIS_SOURCE_CONTROL cases=2 ' in control, 'native result missing')
        require(len(proof['functions']) == 6, 'full native CFG bodies missing')
    return manifest


def profiles():
    manifest = load_manifest()
    by_file = {p['file']: p for p in manifest['profiles']}
    return {sw: {'file': name, 'image': by_file[name]['sha256']}
            for sw, name in manifest['default_reference_files'].items()}


PROFILES = profiles()


def build_snapshot(source, manifest, images_dir):
    sw = source['software']
    data = (images_dir / source['file']).read_bytes()
    require(digest(data) == source['sha256'], 'full factory image SHA differs')
    profile = checksum.find_params(data)
    require(isinstance(profile, checksum.ReadOnlyCRCParams)
            and profile.software == sw and profile.read_only, 'canonical read-only CRC profile differs')
    native_profile = checksum_m73_crc.params(data)
    require(native_profile.software == sw and not checksum_m73_crc.verify(data, native_profile), 'factory application CRC differs')
    proof = next(e for e in manifest['native'] if e['group'] == source['group'])
    require(proof['file'] == source['native_representative'], 'native representative differs')
    # Full encoded bodies, including CALLS and RAM operands, must match the
    # native representative. Relocation differences form separate native groups.
    common = [source['initializer_guard'], *source['helper_guards'].values()]
    for guard in common:
        check_guard(data, guard)
    for name, address in [('lookup', source['lookup']), ('dispatch', source['dispatch']),
                          ('axis', source['axis_helper']), ('one', source['one']), ('two', source['two'])]:
        require(proof['functions'][hex(address)]['fullbody_guard'] == source['helper_guards'][name], 'complete helper transfer differs')
    require(proof['functions'][hex(source['initializer'])]['fullbody_guard'] == source['initializer_guard'], 'initializer transfer differs')
    require(len(source['maps']) == 2, 'exactly two descriptors required')
    from bosch_table_inventory import confirmed

    evidence_dir = ROOT / "data/re/m73_bosch_catalog"
    previous = {g[0]["data"]: g for g in confirmed(source, data, evidence_dir, previous=True)}
    bindings = []
    for original in source["maps"]:
        group = previous.get(original["data"], [])
        if not any(t["caller"] == original["caller"] and t["descriptor"] == original["descriptor"]
                   for t in group):
            raise ValueError("original Bosch table lacks its independently confirmed binding")
        bindings.append((original, group))
    for group in confirmed(source, data, evidence_dir, previous=False):
        bindings.append((group[0], group))
    entries = []
    for table, group in bindings:
        mode, descriptor = int(table["kind"][0]), table["descriptor"]
        require(table['kind'] == f'{mode}D' and table['type_word'] == u16(data, descriptor + 4) == 2
                and u16(data, descriptor + 6) == mode, 'descriptor type differs')
        shape = table['shape']
        require(u16(data, descriptor + 14) == shape[0], 'X count differs')
        if mode == 2:
            require(len(shape) == 2 and u16(data, descriptor + 16) == shape[1], 'Y count differs')
        require(table['slot']['addr'] == source['base'] + 4 * table['index']
                and pointer(data, table['slot']['addr']) == descriptor, 'table index/base resolve differs')
        require(pointer(data, descriptor + (26 if mode == 1 else 36)) == table['data']
                and table['row_stride_bytes'] == 2 * shape[0], 'values pointer/stride differs')
        guards = list(common)
        guards.extend(table[key] for key in ('caller', 'slot', 'descriptor_guard', 'values_guard', 'consumer_read_guard'))
        guards.extend([source['crc_field_guard'], source['tail_guard']])
        for alternate in group:
            desc = alternate["descriptor"]
            slot = alternate["slot"]["addr"]
            caller = alternate["caller"]["addr"]
            index = alternate["index"]
            require(slot == source["base"] + 4 * index and pointer(data,slot) == desc,
                    "alternate map index or pointer differs")
            dispatch = source["dispatch"]
            expected = (bytes.fromhex("e6f8") + index.to_bytes(2, "little")
                        + bytes((0xda, dispatch >> 16)) + (dispatch & 65535).to_bytes(2, "little"))
            require(data[caller:caller+8] == expected, "alternate map caller differs")
            require(alternate["shape"] == shape and alternate["values"] == table["values"]
                    and [a["descriptor"] for a in alternate["axes"]] == [a["descriptor"] for a in table["axes"]],
                    "aliased map has different cells or axes")
            guards.extend(alternate[k] for k in ("caller","slot","descriptor_guard"))
        axes = []
        for number, axis in enumerate(table['axes']):
            address, count = axis['descriptor'], shape[number]
            require(pointer(data, descriptor + (18 if mode == 1 else 20 + 4 * number)) == address, 'axis descriptor binding differs')
            require(axis['slot']['addr'] == source['base'] + 4 * axis['index']
                    and pointer(data, axis['slot']['addr']) == address, 'axis index/base resolve differs')
            require(pointer(data, descriptor + (22 if mode == 1 else 28 + 4 * number))
                    == axis['packed'] == pointer(data, address + 12), 'packed axis pointer differs')
            require(axis['values'] == address + u16(data, address + 6)
                    and axis['mirror_values'] == pointer(data, address + 34), 'inline/mirror axis source differs')
            require(axis['count'] == u16(data, address + 28) + 1 == count, 'axis count differs')
            raw = list(struct.unpack_from('<%dH' % count, data, axis['values']))
            mirror = list(struct.unpack_from('<%dH' % count, data, axis['mirror_values']))
            signed = [v - 65536 if v >= 32768 else v for v in raw]
            require(raw == mirror == axis['raw_u16'] and signed == axis['signed16']
                    and all(a < b for a, b in zip(signed, signed[1:])), 'typed inline/mirror axis differs')
            axes.append(dict(addr=axis['values'], n=count, dtype='u16', signed=True, unit='', stock=raw))
            guards.extend(axis['guards'])
            guards.extend(axis[key] for key in ('mirror_guard', 'slot', 'caller'))
        cells = shape[0] if mode == 1 else shape[0] * shape[1]
        stock = list(struct.unpack_from('<%dH' % cells, data, table['data']))
        require(stock == table['values'], 'raw table words differ')
        lookahead = 2 if mode == 1 else 2 * (shape[0] + 1)
        require(table['consumer_read_guard']['size'] == cells * 2 + lookahead, 'consumer lookahead differs')
        unique = {(g['addr'], g['size'], g['sha256']): g for g in guards}
        for guard in unique.values():
            check_guard(data, guard)
        entry = dict(kind=table['kind'], descriptor_format='bosch_indexed_readonly', read_only=True,
                     factory_only=True, expected_image_sha256=source['sha256'], desc=descriptor,
                     data=table['data'], dtype='u16', shape=shape if mode == 1 else shape[::-1],
                     x=axes[0] if mode == 1 else axes[1], stock=stock,
                     interp=f"FUN_{source['one'] if mode == 1 else source['two']:06X}", name=None, unit='',
                     trust='checked', purpose_trust='unknown', callers=[f"0x{t['caller']['addr']:X}" for t in group],
                     caller_descriptors=[t["descriptor"] for t in group],
                     interp_note='Exact factory read. Signed16 inline axes; external ROM mirrors guarded equal. '
                                 'Raw16 values, unknown physical purpose/units. '
                                 + ('Display X=native Y, display Y=native X; bytes unchanged.' if mode == 2 else 'Display X=native X.'),
                     native_axis_order={'x': 'native_x'} if mode == 1 else {'x': 'native_y', 'y': 'native_x'},
                     native_shape=shape, native_index=table['index'], native_table_base=source['base'],
                     native_table_slot=table['slot']['addr'], native_descriptor_type=2,
                     native_row_stride_bytes=2 * shape[0], consumer_read_guard=table['consumer_read_guard'],
                     unconditional_lookahead_bytes=lookahead,
                     native_axis_sources=[dict(inline=a['values'], mirror=a['mirror_values'], mirror_equal=True,
                                               descriptor=a['descriptor'], index=a['index']) for a in table['axes']],
                     code_guards=sorted(unique.values(), key=lambda g: (g['addr'], g['size'])))
        if mode == 2:
            entry['y'] = axes[0]
        entries.append(entry)
    return {'_meta': dict(sw=sw, image_sha256=source['sha256'], factory_only=True, read_only=True,
                         dpp={}, complete=False, count_1d=sum(t["kind"] == "1D" for t in entries),
                         count_2d=sum(t["kind"] == "2D" for t in entries), native_group=source['group'],
                         native_representative=source['native_representative'], native_transfer=source['transfer'],
                         native_manifest_sha256=MANIFEST_SHA256, source_file=source['file'],
                         native_scope='Own full-image indexed callsites, nodes, representable boundaries, midpoints and emulator stride controls',
                         hardware_executed=False, source='exact helper/initializer CFG bytes and own indexed operands',
                         note='Hash-selected factory-only raw read. Unknown physical purpose/units; no edit/save support.'),
            'maps': entries}


def build(sw, images_dir=None, evidence_dir=None):
    """Return one canonical container, including exact-hash factory variants."""
    manifest = load_manifest(evidence_dir)
    require(sw in manifest['canonical_variants'], 'unmeasured software')
    folder = Path(images_dir) if images_dir else ROOT / 'images/stock_public_c166'
    snapshots = [p for p in manifest['profiles'] if p['software'] == sw]
    default = manifest['default_reference_files'][sw]
    require(sum(p['file'] == default for p in snapshots) == 1, 'default reference ambiguous')
    # Default choice is an explicit reference choice, not a native claim that
    # its filename/variant is the ECU's hardware primary software identity.
    base = build_snapshot(next(p for p in snapshots if p['file'] == default), manifest, folder)
    variants = {p['sha256']: build_snapshot(p, manifest, folder) for p in snapshots if p['file'] != default}
    require(len(variants) == len(snapshots) - 1, 'duplicate whole-image SHA')
    if variants:
        base['_variants'] = variants
        base['_meta']['variant_selection'] = 'canonical ID plus exact whole-image SHA256; no filename inference'
    return base


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images', type=Path, default=ROOT / 'images/stock_public_c166')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'data/maps')
    args = parser.parse_args()
    catalogues = {sw: build(sw, args.images) for sw in PROFILES}
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for sw, catalogue in catalogues.items():
        (args.output_dir / (sw + '.json')).write_text(json.dumps(catalogue, indent=1, ensure_ascii=False) + '\n')
    print(f'{len(catalogues)} canonical catalogues; {len(load_manifest()["profiles"])} exact-factory snapshots')


if __name__ == '__main__':
    main()
