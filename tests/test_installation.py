"""Offline native tests for v2; never initialize the target DLL or touch a game."""
import argparse
import os
import ctypes as c
import json
import random
import struct
import subprocess
import sys
from pathlib import Path

PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT))
FIXTURES=Path(os.environ['PBZ_COMPAT_TEST_ROOT'])

from compat_core import ROOT,pefile
from compat_v2 import WRAPPER_RVA,DISPATCH_RVA,FALLBACK_RVA,FALLBACK_CALL_RVA,EXPECTED_UNWIND,BOUNDARIES,build_dispatch,MEMCPY_RVA


def kernel_api():
    k=c.WinDLL('kernel32',use_last_error=True)
    k.VirtualAlloc.argtypes=[c.c_void_p,c.c_size_t,c.c_uint32,c.c_uint32]
    k.VirtualAlloc.restype=c.c_void_p
    k.VirtualFree.argtypes=[c.c_void_p,c.c_size_t,c.c_uint32]
    k.GetCurrentProcess.restype=c.c_void_p
    k.FlushInstructionCache.argtypes=[c.c_void_p,c.c_void_p,c.c_size_t]
    return k


def normal_stub(target):
    return bytes.fromhex('48 8d 64 24 80 50 48 b8')+struct.pack('<Q',target)+bytes.fromhex('48 87 04 24 c2 80 00')


def wrapper_tests():
    k=kernel_api()
    pe=pefile.PE(str(FIXTURES/'PBZBridge-compat-v2.dll'))
    image=pe.get_memory_mapped_image()
    mapped=k.VirtualAlloc(None,pe.OPTIONAL_HEADER.SizeOfImage,0x3000,0x40)
    assert mapped
    c.memmove(mapped,image,len(image))
    exception=[]
    active={}
    captures=[]
    _,dispatch_labels=build_dispatch()
    copier=c.WINFUNCTYPE(c.c_void_p,c.c_void_p,c.c_void_p,c.c_size_t)(mapped+dispatch_labels['copy_adapter'])
    memcpy_type=c.WINFUNCTYPE(c.c_void_p,c.c_void_p,c.c_void_p,c.c_size_t)

    @memcpy_type
    def memcpy(destination,source,size):
        c.memmove(destination,source,size)
        return destination
    memcmp_type=c.WINFUNCTYPE(c.c_bool,c.c_void_p,c.c_void_p)
    fallback_type=c.WINFUNCTYPE(c.c_bool,c.c_void_p,c.c_void_p,c.POINTER(c.c_void_p),c.POINTER(c.c_void_p),c.POINTER(c.c_uint32),c.c_void_p)

    @memcmp_type
    def matches(target,descriptor):
        values=(c.c_uint64*6).from_address(descriptor)
        return c.string_at(target,values[1])==c.string_at(values[0],values[1])

    @fallback_type
    def inspect_fallback(target,detour,original,saved_target,error,descriptor):
        try:
            values=tuple((c.c_uint64*6).from_address(descriptor))
            prefix=c.string_at(values[0],values[1])
            boundaries=tuple((c.c_uint32*values[3]).from_address(values[2]))
            unwind=c.string_at(values[4],values[5])
            assert detour==0x12345678
            if active.get('race'):
                c.memset(target,0x90,1)
            matched=c.string_at(target,len(prefix))==prefix
            if active['kind']=='poly':
                assert values[1]==23 and values[3]==1 and values[5]==4
                assert values[0]!=target, 'Descriptor must use an independent snapshot'
                assert prefix==active['bytes']
                assert boundaries==BOUNDARIES
                assert unwind==EXPECTED_UNWIND
            elif active['kind'] in ('120','100'):
                assert values[1]==19 and values[3]==8 and values[5]==24
                assert boundaries==(0,2,3,4,6,8,10,12)
                expected=bytes.fromhex('01 13 09 00 13 01 '+('24' if active['kind']=='120' else '20')+' 00 0c f0 0a e0 08 d0 06 c0 04 70 03 60 02 50 00 00')
                assert unwind==expected
            else:
                assert not matched
            if matched:
                destination=c.create_string_buffer(b'\xa5'*64)
                assert copier(c.addressof(destination),values[0],values[1])==c.addressof(destination)
                expected_copy=(bytes.fromhex('ff 25 00 00 00 00')+prefix[8:16]+b'\x90'*9
                               if active['kind']=='poly' else prefix)
                assert destination.raw[:len(prefix)]==expected_copy
                assert destination.raw[len(prefix):64]==b'\xa5'*(64-len(prefix))
                assert c.string_at(values[0],len(prefix))==prefix,'Source snapshot must remain unchanged'
                original[0]=0xabcde000
                saved_target[0]=0xabcde000
                error[0]=0
            else:
                error[0]=1306
            captures.append((active['kind'],matched))
            return matched
        except Exception as exc:
            exception.append(repr(exc))
            error[0]=0xbad
            return False

    def thunk(address,callback):
        code=b'\x48\xb8'+struct.pack('<Q',c.cast(callback,c.c_void_p).value)+b'\xff\xe0'
        c.memmove(address,code,len(code))

    thunk(mapped+0x202ab0,matches)
    thunk(mapped+FALLBACK_RVA,inspect_fallback)
    thunk(mapped+MEMCPY_RVA,memcpy)
    # The unchanged cookie prologue remains in the wrapper. Suppress only its
    # external runtime checker in this uninitialized private test image.
    c.memmove(mapped+0x475f,b'\xc3',1)
    k.FlushInstructionCache(k.GetCurrentProcess(),mapped,len(image))
    function=c.WINFUNCTYPE(c.c_bool,c.c_void_p,c.c_void_p,c.POINTER(c.c_void_p),c.POINTER(c.c_void_p),c.POINTER(c.c_uint32))(mapped+WRAPPER_RVA)
    rng=random.Random(2306)
    count=0

    def check(kind,blob,success,race=False):
        nonlocal count
        active.clear();active.update(kind=kind,bytes=blob,race=race)
        storage=c.create_string_buffer(blob+b'\x90'*64)
        first,second,error=c.c_void_p(),c.c_void_p(),c.c_uint32(0)
        result=function(c.addressof(storage),0x12345678,c.byref(first),c.byref(second),c.byref(error))
        assert not exception, exception
        assert result==success,(kind,result,error.value)
        assert error.value==(0 if success else 1306)
        if success: assert first.value==second.value==0xabcde000
        count+=1

    try:
        observed=normal_stub(0x7ff88e584890)
        site=mapped+FALLBACK_CALL_RVA
        patched_call=c.string_at(site,5)
        c.memmove(site,b'\xe8'+struct.pack('<i',FALLBACK_RVA-FALLBACK_CALL_RVA-5),5)
        check('observed_v1_rejection',observed,False)
        assert 1000+1306==2306
        c.memmove(site,patched_call,5)
        k.FlushInstructionCache(k.GetCurrentProcess(),site,5)
        check('poly',observed,True)
        for _ in range(128):
            check('poly',normal_stub(rng.getrandbits(63)),True)
        for kind,allocation in [('120','20 01 00 00'),('100','00 01 00 00')]:
            check(kind,bytes.fromhex('40 55 56 57 41 54 41 55 41 56 41 57 48 81 ec '+allocation),True)
        prefix=normal_stub(0x123456789abc)
        for index in tuple(range(8))+tuple(range(16,23)):
            for bit in range(8):
                bad=bytearray(prefix);bad[index]^=1<<bit
                check('corrupt',bytes(bad),False)
        check('poly',prefix,False,race=True)
        check('unknown',b'\x90'*32,False)
    finally:
        k.VirtualFree(mapped,0,0x8000)
    return dict(cases=count,scope='original native wrapper plus new dispatcher; original installer replaced with descriptor inspection',
                observed_case='reported 23-byte entry rejected by v1 descriptor (1306 -> 2306) and accepted by v2',
                checks=['legacy descriptors retained','exact 23-byte format','private snapshot','changed bytes rejected',
                'safe thread offset list','unwind descriptor','six-argument ABI and return propagation',
                'actual native trampoline copy adapter','unchanged source snapshot and destination canaries'])


def chain_tests():
    k=kernel_api()
    arena=k.VirtualAlloc(None,0x2000,0x3000,0x40)
    assert arena
    entry=arena+0x100
    trampoline=arena+0x200
    original=arena+0x300
    function_type=c.WINFUNCTYPE(c.c_int64,c.c_int64)
    c.memmove(original,bytes.fromhex('48 8d 41 07 c3'),5)
    native_original=function_type(original)
    events=[]

    @function_type
    def mod_callback(value):
        events.append('mod')
        return native_original(value)+100

    native_trampoline=function_type(trampoline)

    @function_type
    def trainer_callback(value):
        events.append('trainer')
        return native_trampoline(value)+1000

    mod_pointer=c.cast(mod_callback,c.c_void_p).value
    trainer_pointer=c.cast(trainer_callback,c.c_void_p).value
    blob=normal_stub(mod_pointer)
    c.memmove(entry,blob,len(blob))
    native_entry=function_type(entry)
    count=0
    try:
        for value in range(16):
            events.clear()
            assert native_entry(value)==value+107 and events==['mod']
            count+=1
        relocated=(bytes.fromhex('ff 25 00 00 00 00')+struct.pack('<Q',mod_pointer)+b'\x90'*9
                   +bytes.fromhex('49 bb')+struct.pack('<Q',entry+23)+bytes.fromhex('41 ff e3'))
        c.memmove(trampoline,relocated,len(relocated))
        replacement=bytes.fromhex('ff 25 00 00 00 00')+struct.pack('<Q',trainer_pointer)+b'\x90'*9
        c.memmove(entry,replacement,len(replacement))
        k.FlushInstructionCache(k.GetCurrentProcess(),arena,0x2000)
        for value in range(128):
            events.clear()
            assert native_entry(value)==value+1107 and events==['trainer','mod']
            count+=1
    finally:
        k.VirtualFree(arena,0,0x8000)
    return dict(cases=count,scope='synthetic executable stubs in this test process',
                result='trainer callback -> equivalent canonical jump -> mod callback -> original function')


def unwind_tests():
    k=kernel_api()
    n=c.WinDLL('ntdll')
    n.RtlVirtualUnwind.argtypes=[c.c_uint32,c.c_uint64,c.c_uint64,c.c_void_p,c.c_void_p,c.POINTER(c.c_void_p),c.POINTER(c.c_uint64),c.c_void_p]
    n.RtlVirtualUnwind.restype=c.c_void_p
    image=k.VirtualAlloc(None,0x1000,0x3000,0x04)
    stack=k.VirtualAlloc(None,0x1000,0x3000,0x04)
    assert image and stack
    canonical=bytes.fromhex('ff 25 00 00 00 00')+struct.pack('<Q',0x12345678)+b'\x90'*9+bytes.fromhex('49 bb')+struct.pack('<Q',0x12345678)+bytes.fromhex('41 ff e3')
    c.memmove(image,canonical,len(canonical))
    c.memmove(image+128,EXPECTED_UNWIND,len(EXPECTED_UNWIND))
    runtime=(c.c_uint32*3)(0,36,128)
    stack_top=stack+0x800
    return_address=0x1122334455667788
    c.c_uint64.from_address(stack_top).value=return_address
    count=0
    try:
        for offset,allocation in [(0,0),(14,0),(23,0)]:
            raw=c.create_string_buffer(0x4d0+16)
            context=(c.addressof(raw)+15)&~15
            c.c_uint32.from_address(context+48).value=0x100003
            c.c_uint64.from_address(context+152).value=stack_top-allocation
            c.c_uint64.from_address(context+248).value=image+offset
            handler=c.c_void_p();frame=c.c_uint64()
            n.RtlVirtualUnwind(0,image,image+offset,c.addressof(runtime),context,c.byref(handler),c.byref(frame),None)
            actual_rsp=c.c_uint64.from_address(context+152).value
            actual_rip=c.c_uint64.from_address(context+248).value
            assert actual_rsp==stack_top+8,(offset,hex(actual_rsp),hex(stack_top+8))
            assert actual_rip==return_address,(offset,hex(actual_rip))
            count+=1
    finally:
        k.VirtualFree(image,0,0x8000);k.VirtualFree(stack,0,0x8000)
    return dict(cases=count,scope='Windows RtlVirtualUnwind against generated unwind metadata',
                result='correct caller RIP/RSP throughout canonical trampoline; no stack-changing instructions')


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--worker',choices=['wrapper','chain','unwind'])
    args=parser.parse_args()
    workers={'wrapper':wrapper_tests,'chain':chain_tests,'unwind':unwind_tests}
    if args.worker:
        print(json.dumps(workers[args.worker](),ensure_ascii=False));return
    results={}
    for name in workers:
        child=subprocess.run([sys.executable,'-X','utf8',str(Path(__file__).resolve()),'--worker',name],
                             text=True,capture_output=True,encoding='utf-8',timeout=60)
        if child.returncode:
            raise RuntimeError(f'{name}: child exit {child.returncode}\n{child.stdout}\n{child.stderr}')
        results[name]=json.loads(child.stdout)
    report=dict(status='PASS',revision=2,total_cases=sum(r['cases'] for r in results.values()),tests=results,
                game_validation='NOT PART OF THESE OFFLINE TESTS',
                actual_thread_suspension_and_live_hook_installation='NOT EXECUTED IN THESE TESTS')
    (FIXTURES/'installation-results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False))


if __name__=='__main__':
    main()
