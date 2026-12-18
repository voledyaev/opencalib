"""Offline coverage matrix for all 46 declared 797 IDs; no downloads/image writes.

File/package integrity, declared-ID association, DB-byte matching, native-code
fingerprints and stored checksum consistency are separate results. No new save
profile, hardware validity claim or EEPROM extraction is made by this audit.
"""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import zlib

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT/'data/re/797_coverage'
IMAGES = ROOT/'images/stock_public_797'
LOOP = bytes.fromhex('081f1820081f1820')
RELOCATIONS = {
    'DPP0': (0x2e,0x5a,(2,6,10,14,18,0x46,0x4a,0x4e,0x56)),
    'EXTP': (0x28,0x50,(2,6,10,14,18,0x3c,0x40,0x44,0x4c)),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_integrity(row,data):
    archive=IMAGES/'_archives'/row['archive_filename']
    assert archive.stat().st_size==row['archive_bytes'] and digest(archive.read_bytes())==row['archive_sha256']
    result=subprocess.run(['7zz','l','-slt',str(archive)],capture_output=True,text=True,check=True)
    firmware=[]
    for block in result.stdout.split('\n\n'):
        item=dict(line.split(' = ',1)for line in block.splitlines()if' = 'in line)
        if item.get('Path','').lower().endswith('.bin')and'CRC'in item and int(item.get('Size','0'))>=0x20000:
            firmware.append(item)
    matching=[item for item in firmware if int(item['Size'])==len(data) and item['CRC'].lower()==row['archive_entry_crc32']]
    assert len(matching)==1 and zlib.crc32(data)==int(row['archive_entry_crc32'],16)
    return dict(package_integrity_verified=True,archive_sha256=row['archive_sha256'],
                bin_entry_size=len(data),bin_entry_crc32=row['archive_entry_crc32'],
                eeprom_read_or_extracted=False)


def stock_audit(entry,data):
    functions={}
    for name,function in entry['functions'].items():
        edits=function.get('edits',[]);different=[];outside=[]
        for edit in edits:
            address=edit['addr']
            if not 0<=address<len(data):
                outside.append(dict(address=hex(address),expected=edit['stock']))
            elif data[address]!=edit['stock']:
                different.append(dict(address=hex(address),expected=edit['stock'],actual=data[address]))
        functions[name]=dict(total=len(edits),matched=len(edits)-len(different)-len(outside),
                             byte_mismatches=different,outside_available_file=outside,
                             target_effect_verified=False)
    return functions


def inspect_helper(data,loop,kind,reference):
    delta,size,relocations=RELOCATIONS[kind];start=loop-delta
    if start<0 or start%2:return None
    code=data[start:start+size]
    if len(code)!=size:return None
    normalized=bytearray(code)
    for offset in relocations:normalized[offset:offset+2]=reference[offset:offset+2]
    if normalized!=reference:return None
    # Validate operand binding separately from the normalized arithmetic shape.
    u16=lambda offset:struct.unpack_from('<H',code,offset)[0]
    accumulator,pointer,count=u16(2),u16(10),u16(18)
    if u16(6)!=accumulator+2 or u16(14)!=pointer+2:return None
    stores=(0x46,0x4a,0x4e,0x56)if kind=='DPP0'else(0x3c,0x40,0x44,0x4c)
    if tuple(u16(offset)for offset in stores)!=(accumulator,accumulator+2,pointer,pointer+2):return None
    selector=start+size;fallback=selector+0xdc
    if data[selector:selector+4]!=bytes.fromhex('9a896ca0')or data[selector+8:selector+10]!=bytes.fromhex('4842'):return None
    if data[fallback:fallback+2]!=bytes.fromhex('e6f4')or data[fallback+4:fallback+6]!=bytes.fromhex('e6f5'):return None
    offset,page=struct.unpack_from('<H',data,fallback+2)[0],struct.unpack_from('<H',data,fallback+6)[0]
    table_physical=(page<<14)|(offset&0x3fff)
    # These are the two observed mapping hypotheses, not an architecture guess.
    bases=[base for base in (0,0x800000)if 0<=table_physical-base<len(data)-32]
    if len(bases)!=1:return dict(kind=kind,entry_file=hex(start),status='table mapping not uniquely established')
    base=bases[0];table=table_physical-base
    if struct.unpack_from('<II',data,table)!=(0,0x3fff)or struct.unpack_from('<II',data,table+16)!=(0x4000,0x7fff):return None
    records=[];bounds=[]
    for index in range(128):
        descriptor=table+index*16
        if descriptor+16>len(data):break
        first,last,stored,inverse=struct.unpack_from('<4I',data,descriptor)
        length=last-first+1
        if first>last or last>0xffffff or first%2 or length%4 or length>0x4000:break
        calculated=None
        if base<=first<=last<base+len(data):
            calculated=sum(value[0]for value in struct.iter_unpack('<H',data[first-base:last-base+1]))&0xffffffff
        status='missing_physical_bytes'if calculated is None else'matched'if calculated==stored else'mismatch'
        records.append(dict(index=index,start_physical=hex(first),end_physical=hex(last),
                            stored=hex(stored),inverse=hex(inverse),inverse_matches=inverse==stored^0xffffffff,
                            calculated=hex(calculated)if calculated is not None else None,status=status))
        bounds.append((first,last))
    if len(records)not in(34,48):return dict(kind=kind,entry_file=hex(start),status='unrecognized record count',candidate_records=records)
    needle=b'\x46\xf4'+struct.pack('<H',len(records))
    bound_sites=[hex(base+match.start()+max(0,start-0x600))for match in re.finditer(re.escape(needle),data[max(0,start-0x600):start])]
    callers=[hex(base+match.start())for match in re.finditer(re.escape(bytes([0xda,(base+start)>>16])+struct.pack('<H',(base+start)&0xffff)),data)]
    gate_prefix=bytes.fromhex('f3f8410347f85500ea20')
    gates=[]
    for match in re.finditer(re.escape(gate_prefix),data[max(0,start-0x600):start]):
        at=max(0,start-0x600)+match.start()
        gates.append(dict(file=hex(at),physical=hex(base+at),logical_source='0x0341',bypass_value='0x55',
                          target_physical=hex(((base+at)&~0xffff)|struct.unpack_from('<H',data,at+10)[0])))
    result=dict(kind=kind,status='recognized byte signature and table',entry_file=hex(start),entry_physical=hex(base+start),
                code_sha256=digest(code),normalized_code_sha256=digest(normalized),exact_reference_helper_bytes=code==reference,
                accumulator_logical=hex(accumulator),pointer_logical=hex(pointer),count_logical=hex(count),
                selector_file=hex(selector),selector_sha256=digest(data[selector:selector+0xee]),
                fallback_page=hex(page),fallback_offset=hex(offset),table_physical=hex(table_physical),table_file=hex(table),
                mapping_base_candidate=hex(base),mapping_evidence='native table pointer and checksum-range agreement; hardware map unverified',
                record_count=len(records),native_count_compare_sites=bound_sites,direct_CALLS_candidates=callers,
                records=records,bounds_sha256=digest(b''.join(struct.pack('<II',a,z)for a,z in bounds)),
                stored_matches=sum(record['status']=='matched'for record in records),
                mismatches=sum(record['status']=='mismatch'for record in records),
                missing=sum(record['status']=='missing_physical_bytes'for record in records),
                all_inverses_match=all(record['inverse_matches']for record in records),
                caller_predicate_candidates=gates,native_emulation_executed_in_this_audit=False,
                exact_mcu_verified=False,hardware_executed=False)
    if kind=='DPP0':
        windows=[(start,start+0x5a),(start+0x5a,start+0x148),(start-0x43c,start-0x3dc),(start-0x39c,start-0x266)]
        result['candidate_anchor_windows']=[dict(start=hex(a),end_exclusive=hex(z),sha256=digest(data[a:z]))for a,z in windows]
        result['anchor_group_key']=digest(''.join(row['sha256']for row in result['candidate_anchor_windows']).encode())
    else:
        result['anchor_group_key']=digest((result['code_sha256']+result['selector_sha256']).encode())
    return result


def matrix(reports, *, russian=False):
    if russian:
        lines = [
            "# 797 · матрица покрытия",
            "",
            "[English](matrix.md) · Русский · [Отчёт](REPORT.ru.md)",
            "",
            "Этапы из `manifest.json` обозначают первые шесть файлов (`previous6`) "
            "и остальные сорок (`remaining40`).",
            "",
            "| Заявленный ID | Этап | Архив | ID в образе | Байты БД | Контрольные суммы "
            "| Известные фрагменты кода | Группа |",
        ]
    else:
        lines = [
            "# 797 · coverage matrix",
            "",
            "English · [Русский](matrix.ru.md) · [Report](REPORT.md)",
            "",
            "The phases in `manifest.json` identify the first six files (`previous6`) "
            "and the remaining forty (`remaining40`).",
            "",
            "| Declared ID | Phase | Package | ID in image | DB bytes | Checksums "
            "| Known anchors | Group |",
        ]
    lines.append("|---|---|---|---|---:|---|---|---|")
    for row in reports:
        primary = row["primary"]
        checksum = "неизвестно" if russian else "unknown"
        if primary:
            checksum = f"{primary['stored_matches']}/{primary['record_count']}"
            missing = primary["missing"]
            if missing:
                checksum += f" (нет данных для {missing})" if russian else f" ({missing} missing)"
        slot = row["observed_software_slot"]
        if row["declared_identifier_found"]:
            identity = "да" if russian else "yes"
            if slot and slot != row["software"]:
                identity += f" (основной ID {slot})" if russian else f" (primary ID {slot})"
        elif row["software"] == "33XCO305":
            identity = "непроверенный псевдоним B120ER17" if russian else "unverified alias B120ER17"
        else:
            identity = "не подтверждён" if russian else "unverified"
        package = "CRC и SHA совпали" if russian else "CRC and SHA match"
        anchors = ",".join(row["matching_known_code_anchors"]) or "—"
        group = primary["anchor_group_key"][:12] if primary else "—"
        lines.append(
            f"| {row['software']} | {row['phase']} | {package} | {identity} "
            f"| {row['markup_matched']}/{row['markup_total']} | {checksum} | {anchors} | {group} |"
        )
    return "\n".join(lines) + "\n"


def main():
    manifest=json.loads((OUT/'manifest.json').read_text());db=json.loads((ROOT/'data/markup.json').read_text())
    declared={sw for sw,entry in db.items()if sw!='_meta'and entry.get('type')=='797+'}
    assert declared=={row['software']for row in manifest['entries']}and len(declared)==46
    assert sum(row['archive_bytes']for row in manifest['entries']if row['phase']=='remaining40')<=150000000
    ref=(IMAGES/'B120EQ16.bin').read_bytes();old=(IMAGES/'B103EQ09.bin').read_bytes()
    assert digest(ref)=='ec6ccc8228bce456cba9ba2ff3c2bd916446f40c9b7e838abb57f9d90b9edb7b'
    assert digest(old)=='15cd409aab872cda11d923cb267cebf3a7d8de18bee3eaf198684ebd4fcfa623'
    references={'DPP0':ref[0x958f0:0x9594a],'EXTP':old[0x7020a:0x7025a]}
    bounds_ref=digest(b''.join(ref[0xb7800+i*16:0xb7800+i*16+8]for i in range(48)))
    known=json.loads((ROOT/'data/re/797_additional/profile_guards.json').read_text())
    known.append(dict(software='B120EQ16',identifier_offset='0xb8337',anchors=[dict(start=hex(a),end_exclusive=hex(z),sha256=digest(ref[a:z]))for a,z in [(0x958f0,0x9594a),(0x9594a,0x95a38),(0x954b4,0x95514),(0x95554,0x9568a)]],bounds_sha256=bounds_ref))
    reports=[];by_sha=defaultdict(list);groups=defaultdict(list)
    for row in manifest['entries']:
        sw=row['software'];data=(IMAGES/row['bin_filename']).read_bytes()
        assert len(data)==row['bin_size']and digest(data)==row['bin_sha256']
        integrity=archive_integrity(row,data);functions=stock_audit(db[sw],data)
        helpers=[]
        for match in re.finditer(re.escape(LOOP),data):
            loop=match.start();kind='DPP0'if data[loop-2:loop]==bytes.fromhex('0d04')else'EXTP'if data[loop-2:loop]==bytes.fromhex('dc74')else None
            if kind:
                helper=inspect_helper(data,loop,kind,references[kind])
                if helper:helpers.append(helper)
        primary=next((helper for helper in helpers if helper['kind']=='DPP0'and helper['status']=='recognized byte signature and table'),None)
        if primary is None:primary=next((helper for helper in helpers if helper['status']=='recognized byte signature and table'),None)
        match_profiles=[]
        if primary:
            for profile in known:
                if primary['bounds_sha256']==profile['bounds_sha256']and all(digest(data[int(anchor['start'],16):int(anchor['end_exclusive'],16)])==anchor['sha256']for anchor in profile['anchors']):
                    match_profiles.append(profile['software'])
        observed_id=None
        if primary and primary['kind']=='DPP0'and re.fullmatch(rb'[A-Za-z0-9]{8}',data[0xb8337:0xb833f]):observed_id=data[0xb8337:0xb833f].decode('ascii')
        identifier_found=sw.encode()in data
        format_status='recognized native checksum signatures'if primary else'format not established'
        marker=None
        if data.startswith(b'SMS-SoftBschM797oc'):
            marker='SMS-SoftBschM797oc';format_status='vendor container marker; decoded image address map not established'
        container_details=None
        if marker:
            text_checks={}
            for encoding in ('ascii','utf-8','utf-16le','utf-16be'):
                try:
                    data.decode(encoding);text_checks[encoding]=True
                except UnicodeError:
                    text_checks[encoding]=False
            listing=subprocess.run(['7zz','l','-slt',str(IMAGES/row['bin_filename'])],capture_output=True,text=True)
            container_details=dict(marker=marker,whole_text_decoding=text_checks,
                                   standard_archive_reader_returncode=listing.returncode,
                                   recognized_archive_types=[line.split(' = ',1)[1]for line in listing.stdout.splitlines()if line.startswith('Type = ')],
                                   decoded_payload=False,decoded_payload_ranges=None)
        native_id_match=observed_id==sw if observed_id is not None else identifier_found
        report=dict(software=sw,phase=row['phase'],catalog_link_observed=row['catalog_link_observed'],size=len(data),sha256=row['bin_sha256'],
                    package=integrity,declared_identifier_found=identifier_found,
                    declared_identifier_locations=[hex(match.start())for match in re.finditer(re.escape(sw.encode()),data)],
                    observed_software_slot=observed_id,
                    association_status='identifier observed'if native_id_match else'declared ID not independently observed',
                    format_status=format_status,container_marker=marker,container_inspection=container_details,decoded_container_payload_ranges=None,
                    standard_archive_or_hex_magic=bool(data.startswith((b'PK\x03\x04',b'Rar!',b'\x1f\x8b',b'BZh',bytes.fromhex('fd377a585a00'),b':'))or re.match(rb'\s*S[0-9]',data)),
                    complete_ASCII_text=all(byte in b'\r\n\t'or 32<=byte<=126 for byte in data),
                    startup_DPP_bytes_match_reference=bool(primary and primary['kind']=='DPP0'and data[0x258:0x268]==ref[0x258:0x268]),
                    functions=functions,markup_total=sum(value['total']for value in functions.values()),
                    markup_matched=sum(value['matched']for value in functions.values()),
                    markup_mismatch=sum(len(value['byte_mismatches'])for value in functions.values()),
                    markup_outside=sum(len(value['outside_available_file'])for value in functions.values()),
                    helpers=helpers,primary=primary,same_B120_bounds=bool(primary and primary['bounds_sha256']==bounds_ref),
                    matching_known_code_anchors=match_profiles,
                    full_known_ID_and_anchor_match=sw in match_profiles and native_id_match,
                    current_native_execution=False,current_hardware_execution=False,source_or_DB_modified=False,
                    proposed_new_save_profile=False)
        if primary:groups[primary['anchor_group_key']].append(sw)
        by_sha[report['sha256']].append(sw);reports.append(report)
    for report in reports:
        duplicates=by_sha[report['sha256']]
        report['same_BIN_SHA_declared_IDs']=duplicates
        report['distinct_BIN_for_declared_ID']=len(duplicates)==1
        if len(duplicates)>1 and not report['declared_identifier_found']:
            report['association_status']='catalog alias/duplicate BIN; declared ID unverified'
        elif len(duplicates)>1 and report['observed_software_slot']!=report['software']:
            report['association_status']='declared ID observed outside primary software slot; duplicate BIN'
    summary=dict(declared=46,previous=6,remaining=40,remaining_catalog_links=sum(row['catalog_link_observed']for row in reports if row['phase']=='remaining40'),
                 remaining_archives_bytes=manifest['remaining_archive_bytes'],download_cap_bytes=150000000,
                 packages_verified=len(reports),unique_BIN_SHA=len(by_sha),
                 formats=dict(Counter(row['format_status']for row in reports)),
                 checksum_results=dict(Counter('no recognized checksum'if not row['primary']else f"{row['primary']['stored_matches']}/{row['primary']['record_count']}; missing={row['primary']['missing']}"for row in reports)),
                 markup_all_matched=sum(row['markup_total']==row['markup_matched']for row in reports),
                 markup_byte_mismatch=sum(row['markup_mismatch']>0 for row in reports),
                 markup_outside_file=sum(row['markup_outside']>0 for row in reports),
                 strict_primary_anchor_groups=len(groups),no_new_native_or_product_enablement=True)
    (OUT/'coverage.json').write_text(json.dumps(dict(summary=summary,images=reports),indent=2)+'\n')
    group_rows=[]
    for key,names in sorted(groups.items(),key=lambda item:item[1][0]):
        samples=[row for row in reports if row['software']in names];primary=samples[0]['primary']
        group_rows.append(dict(key=key,IDs=names,representative=names[0],kind=primary['kind'],entry_file=primary['entry_file'],
                               anchors=primary.get('candidate_anchor_windows'),code_sha256=primary['code_sha256'],
                               selector_sha256=primary['selector_sha256'],bounds_sha256=primary['bounds_sha256'],
                               matching_known_code_profiles=sorted(set(name for sample in samples for name in sample['matching_known_code_anchors'])),
                               arithmetic_template=primary['normalized_code_sha256'],
                               prior_native_images=[name for name in names if next(row for row in manifest['entries']if row['software']==name)['phase']=='previous6'],
                               new_native_executed=False))
    (OUT/'groups.json').write_text(json.dumps(group_rows,indent=2)+'\n')
    (OUT/'matrix.md').write_text(matrix(reports), encoding='utf-8')
    (OUT/'matrix.ru.md').write_text(matrix(reports, russian=True), encoding='utf-8')
    print(json.dumps(summary,ensure_ascii=False,indent=2))

if __name__=='__main__':
    main()
