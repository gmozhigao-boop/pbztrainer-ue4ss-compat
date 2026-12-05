"""Build a separately named trainer with a narrowly extended jump decoder.

Does not launch a trainer, load a target DLL, or change an installed game.
"""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
import capstone
import pefile

BRIDGE_RESOURCE_OFFSET = 0x105DD8
BRIDGE_SIZE = 9494528
EXE_SHA256 = 'c9e621394d90e41b3bf4885d636d6ade7a17cdf4585a7bdc8a77562d260ddc87'
BRIDGE_SHA256 = 'a4a3e1479d1d74fcc6b686bcfb037767f4adaa5b2da0dd6f602845100ab927cc'
SIGNATURE = bytes.fromhex('8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae')
CLASSIFIER_RVA = 0x334D0
OLD_END_RVA = 0x33591
NEXT_FUNCTION_RVA = 0x335D0
SAFE_READ_RVA = 0x342E0
if not __debug__:
    raise RuntimeError('Run without Python -O: patch invariants must remain enabled.')


class Assembler:
    def __init__(self, base):
        self.base = base
        self.items = []

    def emit(self, value):
        self.items.append(('data', bytes.fromhex(value)))

    def label(self, name):
        self.items.append(('label', name))

    def jump(self, name, condition=None):
        self.items.append(('jump', name, condition))

    def call(self, address):
        self.items.append(('call', address))

    def tail(self,address):
        self.items.append(('tail',address))

    def rip(self,prefix,label):
        self.items.append(('rip',bytes.fromhex(prefix),label))

    def finish(self):
        long_jumps = set()
        while True:
            labels, positions = {}, []
            offset = 0
            for i, item in enumerate(self.items):
                positions.append(offset)
                if item[0] == 'label': labels[item[1]] = offset
                elif item[0] == 'data': offset += len(item[1])
                elif item[0] in ('call','tail'): offset += 5
                elif item[0] == 'rip': offset += len(item[1])+4
                else: offset += (6 if item[2] else 5) if i in long_jumps else 2
            changed = False
            for i, item in enumerate(self.items):
                if item[0] != 'jump' or i in long_jumps: continue
                distance = labels[item[1]] - positions[i] - 2
                if not -128 <= distance <= 127:
                    long_jumps.add(i)
                    changed = True
            if not changed: break
        output = bytearray()
        for i, item in enumerate(self.items):
            if item[0] == 'data': output += item[1]
            elif item[0] == 'label': pass
            elif item[0] == 'call': output += b'\xe8' + struct.pack('<i', item[1] - self.base - len(output) - 5)
            elif item[0] == 'tail': output += b'\xe9' + struct.pack('<i', item[1] - self.base - len(output) - 5)
            elif item[0] == 'rip':
                output += item[1]+struct.pack('<i',labels[item[2]]-len(output)-len(item[1])-4)
            elif i in long_jumps:
                prefix = bytes([0x0f, 0x80+item[2]]) if item[2] is not None else b'\xe9'
                length = len(prefix)+4
                output += prefix + struct.pack('<i', labels[item[1]]-len(output)-length)
            else:
                opcode = 0x70+item[2] if item[2] is not None else 0xeb
                output += bytes([opcode]) + struct.pack('<b', labels[item[1]]-len(output)-2)
        return bytes(output), {name:self.base+offset for name,offset in labels.items()}


def build_decoder():
    a = Assembler(CLASSIFIER_RVA)
    # Preserve the original 15-byte prologue and its existing unwind metadata.
    a.emit('48 89 6c 24 08 48 89 74 24 10 57 48 83 ec 30')
    a.emit('48 8b f9 48 8b f2')  # rdi=entry, rsi=output
    a.emit('41 b8 0e 00 00 00 48 8d 54 24 20')
    a.call(SAFE_READ_RVA)
    a.emit('84 c0'); a.jump('fail',4)
    a.emit('0f b7 44 24 20')

    # E9 rel32, unchanged.
    a.emit('3c e9'); a.jump('indirect',5)
    a.emit('48 63 44 24 21 48 8d 44 07 05 48 89 06 b8 05 00 00 00')
    a.jump('done')

    # FF 25 disp32, unchanged (6 bytes, or 14 for an inline pointer).
    a.label('indirect')
    a.emit('66 3d ff 25'); a.jump('short_inplace',5)
    a.emit('48 63 4c 24 22 48 8d 4c 0f 06 48 8b d6 41 b8 08 00 00 00')
    a.call(SAFE_READ_RVA)
    a.emit('84 c0'); a.jump('fail',4)
    a.emit('b8 06 00 00 00 83 7c 24 22 00'); a.jump('done',5)
    a.emit('b8 0e 00 00 00'); a.jump('done')

    a.label('fail'); a.emit('33 c0')
    a.label('done')
    a.emit('48 8b 6c 24 40 48 8b 74 24 48 48 83 c4 30 5f c3')

    # PolyHook INPLACE_SHORT: mov rax, imm64; push rax; ret (12 bytes).
    a.label('short_inplace')
    a.emit('66 3d 48 b8'); a.jump('inplace',5)
    a.emit('66 81 7c 24 2a 50 c3'); a.jump('fail',5)
    a.emit('48 8b 44 24 22 48 89 06 b8 0c 00 00 00'); a.jump('done')

    # PolyHook INPLACE: lea rsp,[rsp-80]; push rax; mov rax,imm64;
    # xchg [rsp],rax; ret 80 (23 bytes). Validate every fixed byte.
    a.label('inplace')
    a.emit('48 b8 48 8d 64 24 80 50 48 b8 48 39 44 24 20'); a.jump('fail',5)
    a.emit('48 8d 4f 08 48 8d 54 24 20 41 b8 0f 00 00 00')
    a.call(SAFE_READ_RVA)
    a.emit('84 c0'); a.jump('fail',4)
    a.emit('81 7c 24 28 48 87 04 24'); a.jump('fail',5)
    a.emit('66 81 7c 24 2c c2 80'); a.jump('fail',5)
    a.emit('80 7c 24 2e 00'); a.jump('fail',5)
    a.emit('48 8b 44 24 20 48 89 06 b8 17 00 00 00'); a.jump('done')
    return a.finish()


def patch_bridge(original):
    assert hashlib.sha256(original).hexdigest() == BRIDGE_SHA256, 'Unexpected embedded module'
    pe = pefile.PE(data=original)
    decoder, labels = build_decoder()
    region_start = pe.get_offset_from_rva(CLASSIFIER_RVA)
    region_end = pe.get_offset_from_rva(NEXT_FUNCTION_RVA)
    assert len(decoder) <= region_end-region_start, f'Decoder is too large: {len(decoder)}'
    assert original[region_start:region_start+15] == decoder[:15], 'Prologue changed'
    padding = original[pe.get_offset_from_rva(OLD_END_RVA):region_end]
    assert padding == b'\xcc' * len(padding), 'Unexpected live code in padding'
    patched = bytearray(original)
    patched[region_start:region_end] = decoder.ljust(region_end-region_start,b'\xcc')
    entry = next(e for e in pe.DIRECTORY_ENTRY_EXCEPTION if e.struct.BeginAddress == CLASSIFIER_RVA)
    assert entry.struct.EndAddress == OLD_END_RVA
    new_end = CLASSIFIER_RVA + len(decoder)
    struct.pack_into('<I',patched,entry.struct.get_file_offset()+4,new_end)
    updated = pefile.PE(data=bytes(patched))
    checksum_offset = updated.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',patched,checksum_offset,updated.generate_checksum())
    allowed = [(region_start,region_end),(entry.struct.get_file_offset()+4,entry.struct.get_file_offset()+8),
               (checksum_offset,checksum_offset+4)]
    assert all(any(start <= index < end for start,end in allowed)
               for index,(before,after) in enumerate(zip(original,patched)) if before != after)
    assert len(original) == len(patched)
    dis = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    instructions = list(dis.disasm(decoder,CLASSIFIER_RVA))
    assert sum(i.size for i in instructions) == len(decoder), 'Invalid instruction bytes'
    return bytes(patched), {'decoder_bytes':len(decoder),'classifier_rva':hex(CLASSIFIER_RVA),
                           'old_end_rva':hex(OLD_END_RVA),'new_end_rva':hex(new_end),'labels':labels,
                           'unwind_info_rva':hex(entry.struct.UnwindData),
                           'allowed_modified_file_ranges':allowed}, instructions


def read_string(data,pos):
    value,shift = 0,0
    while True:
        byte = data[pos]; pos += 1
        value |= (byte & 127) << shift
        if not byte & 128: break
        shift += 7
        assert shift <= 28
    return data[pos:pos+value].decode('utf-8'),pos+value


def write_string(value):
    payload = value.encode('utf-8')
    length,output = len(payload),bytearray()
    while length >= 128:
        output.append((length & 127)|128); length >>= 7
    output.append(length)
    return bytes(output)+payload


def read_bundle(data):
    marker = data.find(SIGNATURE)
    assert marker >= 8 and data.count(SIGNATURE) == 1
    header = struct.unpack_from('<Q',data,marker-8)[0]
    major,minor,count = struct.unpack_from('<IIi',data,header)
    assert major == 6
    bundle_id,pos = read_string(data,header+12)
    locations = data[pos:pos+40]; pos += 40
    entries = []
    for _ in range(count):
        offset,size,compressed_size,kind = struct.unpack_from('<qqqB',data,pos); pos += 25
        name,pos = read_string(data,pos)
        assert 0 <= offset < header and size > 0
        entries.append(dict(offset=offset,size=size,compressed_size=compressed_size,kind=kind,name=name))
    assert pos == len(data), 'Unexpected data after bundle manifest'
    return dict(marker=marker,header=header,major=major,minor=minor,bundle_id=bundle_id,locations=locations,entries=entries)


def payload(data,entry):
    size = entry['compressed_size'] or entry['size']
    raw = data[entry['offset']:entry['offset']+size]
    result = zlib.decompress(raw,-15) if entry['compressed_size'] else raw
    assert len(result) == entry['size']
    return result


def unpack_original(original):
    if hashlib.sha256(original).hexdigest() != EXE_SHA256:
        raise ValueError('Unsupported original EXE. Only the pinned upstream v1.11.16 build is supported.')
    bundle=read_bundle(original)
    entry=next(e for e in bundle['entries'] if e['name']=='PBZTrainer.dll')
    managed=payload(original,entry)
    bridge=managed[BRIDGE_RESOURCE_OFFSET:BRIDGE_RESOURCE_OFFSET+BRIDGE_SIZE]
    if len(bridge)!=BRIDGE_SIZE or hashlib.sha256(bridge).hexdigest()!=BRIDGE_SHA256:
        raise ValueError('Embedded bridge identity check failed.')
    return bundle,entry,managed,bridge


def build(original_path,output_path,patcher):
    original_path,output_path=Path(original_path).resolve(),Path(output_path).resolve()
    verification_path=output_path.with_suffix('.verification.json')
    if original_path==output_path:
        raise ValueError('Input and output must be different files.')
    if output_path.exists() or verification_path.exists():
        raise FileExistsError('Output or verification report already exists. Choose a new output filename.')
    original=original_path.read_bytes()
    bundle,entry,managed,original_bridge=unpack_original(original)
    patched_bridge,details,instructions = patcher(original_bridge)
    offset = managed.find(original_bridge)
    assert offset >= 0 and managed.count(original_bridge) == 1
    patched_managed = managed[:offset]+patched_bridge+managed[offset+len(original_bridge):]
    assert len(managed) == len(patched_managed)
    comp = zlib.compressobj(9,zlib.DEFLATED,-15)
    packed = comp.compress(patched_managed)+comp.flush()
    # Append the replacement assembly before a new manifest. All other bundle
    # payload offsets and alignments remain byte-for-byte unchanged.
    output = bytearray(original[:bundle['header']])
    new_entry_offset = len(output)
    output += packed
    new_header = len(output)
    new_id = 'pbz-ue4ss-' + hashlib.sha256(patched_managed).hexdigest()[:22]
    output += struct.pack('<IIi',bundle['major'],bundle['minor'],len(bundle['entries']))
    output += write_string(new_id) + bundle['locations']
    for item in bundle['entries']:
        record = item.copy()
        if item is entry:
            record.update(offset=new_entry_offset,compressed_size=len(packed))
        output += struct.pack('<qqqB',record['offset'],record['size'],record['compressed_size'],record['kind'])
        output += write_string(record['name'])
    struct.pack_into('<Q',output,bundle['marker']-8,new_header)
    check = read_bundle(bytes(output))
    assert len(check['entries']) == len(bundle['entries'])
    for old,new in zip(bundle['entries'],check['entries']):
        assert old['name'] == new['name']
        expected = patched_managed if old is entry else payload(original,old)
        assert payload(bytes(output),new) == expected, f"Bundle payload mismatch: {old['name']}"
    # Re-read the replacement module from the completed executable.
    final_managed = payload(bytes(output),next(e for e in check['entries'] if e['name']=='PBZTrainer.dll'))
    assert final_managed[offset:offset+len(patched_bridge)] == patched_bridge
    output_path.parent.mkdir(parents=True,exist_ok=True)
    report = dict(status='Binary checks passed; runtime results depend on the supported configuration',revision=2,tool_version='0.1.0',
        original_exe_sha256=EXE_SHA256,original_bridge_sha256=BRIDGE_SHA256,
        output_exe_sha256=hashlib.sha256(output).hexdigest(),output_bytes=len(output),
        patched_bridge_sha256=hashlib.sha256(patched_bridge).hexdigest(),
        verified_bundle_payloads=len(bundle['entries']),changed_bundle_payload='PBZTrainer.dll',
        unchanged_bridge_size=len(patched_bridge),resource_offset=offset,decoder=details,
        supported_new_forms=['PolyHook INPLACE (23 bytes)','PolyHook INPLACE_SHORT (12 bytes)'],
        retained_checks=['original game bytes from disk','remaining prologue comparison','executable memory checks',
                         'UE4SS module identity','bounded jump chain and cycle detection'])
    with output_path.open('xb') as stream:
        stream.write(output)
    with verification_path.open('x',encoding='utf-8') as stream:
        json.dump(report,stream,ensure_ascii=False,indent=2)
        stream.write('\n')
    return report
