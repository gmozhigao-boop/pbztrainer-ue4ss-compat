"""Extend the existing absolute frame-hook fallback for the observed UE4SS stub."""
import json
import struct
from pathlib import Path

import compat_core as base
from compat_core import Assembler,pefile,capstone

DISPATCH_RVA=0x2E00D0
DISPATCH_LIMIT=0x2E01E8
FALLBACK_CALL_RVA=0x201DAA
COPY_CALL_RVA=0x201EF9
MEMCPY_RVA=0x47AF
FALLBACK_RVA=0x201E20
WRAPPER_RVA=0x201C90
EXPECTED_UNWIND=bytes.fromhex('01 00 00 00')
BOUNDARIES=(0,)


def build_dispatch():
    a=Assembler(DISPATCH_RVA)
    # Leaf tail dispatcher: no RSP changes, no nonvolatile register writes,
    # no calls. Original six arguments and return address remain intact.
    a.emit('48 b8 48 8d 64 24 80 50 48 b8 48 39 01')
    a.jump('fallback',5)
    a.emit('81 79 10 48 87 04 24');a.jump('fallback',5)
    a.emit('66 81 79 14 c2 80');a.jump('fallback',5)
    a.emit('80 79 16 00');a.jump('fallback',5)
    # Sixth Win64 argument is the caller-owned descriptor. The original
    # wrapper has a verified unused 24-byte local after its unwind buffer.
    a.emit('4c 8b 54 24 30')
    a.emit('f3 0f 6f 01 f3 41 0f 7f 42 48')
    a.emit('48 8b 41 0f 49 89 42 57')
    a.emit('49 8d 42 48 49 89 02 49 c7 42 08 17 00 00 00')
    a.rip('48 8d 05','boundaries')
    a.emit('49 89 42 10 49 c7 42 18 01 00 00 00')
    a.rip('48 8d 05','unwind')
    a.emit('49 89 42 20 49 c7 42 28 04 00 00 00')
    a.label('fallback')
    a.tail(FALLBACK_RVA)
    a.label('code_end')
    a.label('boundaries')
    a.emit(struct.pack('<I',0).hex())
    a.label('unwind')
    a.emit(EXPECTED_UNWIND.hex())
    # The separate copy adapter converts only the validated 23-byte stub in
    # the newly allocated trampoline, keeping the source snapshot unchanged.
    # This eliminates RET imm16 from the copied executable code, avoiding its
    # Windows unwind ambiguity. Only original offset zero is remapped; the
    # unchanged installer rejects a suspended thread inside the other offsets.
    a.label('copy_adapter')
    a.emit('41 83 f8 17');a.jump('copy_original',5)
    a.emit('48 b8 48 8d 64 24 80 50 48 b8 48 39 02');a.jump('copy_original',5)
    a.emit('81 7a 10 48 87 04 24');a.jump('copy_original',5)
    a.emit('66 81 7a 14 c2 80');a.jump('copy_original',5)
    a.emit('80 7a 16 00');a.jump('copy_original',5)
    a.emit('66 c7 01 ff 25 c7 41 02 00 00 00 00')
    a.emit('48 8b 42 08 48 89 41 06')
    a.emit('48 b8 90 90 90 90 90 90 90 90 48 89 41 0e c6 41 16 90')
    a.emit('48 8b c1 c3')
    a.label('copy_original');a.tail(MEMCPY_RVA)
    a.label('copy_end')
    return a.finish()


def patch_bridge_v2(original):
    patched,details,instructions=base.patch_bridge(original)
    pe=pefile.PE(data=patched)
    dispatcher,labels=build_dispatch()
    assert DISPATCH_RVA+len(dispatcher)<=DISPATCH_LIMIT
    start=pe.get_offset_from_rva(DISPATCH_RVA)
    end=start+len(dispatcher)
    assert original[start:end]==b'\xcc'*len(dispatcher)
    assert not any(e.struct.BeginAddress < DISPATCH_RVA+len(dispatcher) and e.struct.EndAddress>DISPATCH_RVA
                   for e in pe.DIRECTORY_ENTRY_EXCEPTION)
    site=pe.get_offset_from_rva(FALLBACK_CALL_RVA)
    expected=b'\xe8'+struct.pack('<i',FALLBACK_RVA-FALLBACK_CALL_RVA-5)
    assert original[site:site+5]==expected
    copy_site=pe.get_offset_from_rva(COPY_CALL_RVA)
    assert original[copy_site:copy_site+5]==b'\xe8'+struct.pack('<i',MEMCPY_RVA-COPY_CALL_RVA-5)
    # Original wrapper: 160-byte allocation; descriptor at RSP+48; old
    # unwind buffer at +96; unused snapshot at +120; security cookie +144.
    assert original[pe.get_offset_from_rva(WRAPPER_RVA):pe.get_offset_from_rva(WRAPPER_RVA)+23] == bytes.fromhex(
        '40 55 53 56 57 41 54 41 56 41 57 48 8d 6c 24 e1 48 81 ec a0 00 00 00')
    result=bytearray(patched)
    result[start:end]=dispatcher
    result[site:site+5]=b'\xe8'+struct.pack('<i',DISPATCH_RVA-FALLBACK_CALL_RVA-5)
    result[copy_site:copy_site+5]=b'\xe8'+struct.pack('<i',labels['copy_adapter']-COPY_CALL_RVA-5)
    checksum_offset=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    check=pefile.PE(data=bytes(result))
    struct.pack_into('<I',result,checksum_offset,check.generate_checksum())
    allowed=details['allowed_modified_file_ranges']+[(start,end),(site,site+5),(copy_site,copy_site+5)]
    assert all(any(a<=i<b for a,b in allowed) for i,(x,y) in enumerate(zip(original,result)) if x!=y)
    assert len(result)==len(original)
    dis=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    code_size=labels['code_end']-DISPATCH_RVA
    code=list(dis.disasm(dispatcher[:code_size],DISPATCH_RVA))
    copy_code=list(dis.disasm(dispatcher[labels['copy_adapter']-DISPATCH_RVA:],labels['copy_adapter']))
    assert sum(i.size for i in code)==code_size
    assert not any(i.mnemonic in ('call','push','pop') for i in code)
    assert not any(i.op_str.startswith('rsp,') for i in code)
    assert sum(i.size for i in copy_code)==labels['copy_end']-labels['copy_adapter']
    assert not any(i.mnemonic in ('call','push','pop') or i.op_str.startswith('rsp,') for i in copy_code)
    details['allowed_modified_file_ranges']=allowed
    details['frame_fallback']={
        'observed_error':2306,'composition':'1000 + ERROR_REVISION_MISMATCH (1306)',
        'call_site_rva':hex(FALLBACK_CALL_RVA),'original_callee_rva':hex(FALLBACK_RVA),
        'leaf_dispatcher_rva':hex(DISPATCH_RVA),'leaf_dispatcher_bytes':len(dispatcher),
        'code_bytes':code_size,'labels':labels,'boundaries':BOUNDARIES,
        'unwind_info':EXPECTED_UNWIND.hex(' '),
        'snapshot':'23-byte private copy in original wrapper unused local storage',
        'trampoline':'equivalent FF25 absolute jump plus 9 NOPs; no stack modification',
        'thread_context_policy':'offset zero only; unchanged installer safely rejects threads inside the overwritten stub',
        'retained_checks':'unaltered original installer performs byte comparison, thread freezing/context remapping, page protection and write verification',
        'scope':'Only exact 23-byte PolyHook INPLACE; other entries retain original descriptors',
    }
    assert base.hashlib.sha256(result).hexdigest()=='aa2dda7bf33ccde4665ca150a04493b0fa4e27b3bc984f44d0b8db3e71dde765'
    return bytes(result),details,instructions
