"""Execute only the isolated entry decoder, never a DLL initialization routine.

Each variant runs in its own child process. Reads are redirected to Windows'
ReadProcessMemory against the test process, including real guard-page cases.
"""
import argparse
import os
import ctypes as c
import hashlib
import json
import random
import struct
import subprocess
import sys
from pathlib import Path

PROJECT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(PROJECT))
FIXTURES=Path(os.environ['PBZ_COMPAT_TEST_ROOT'])

from compat_core import ROOT, CLASSIFIER_RVA, SAFE_READ_RVA
import pefile


def worker(variant):
    kernel = c.WinDLL('kernel32',use_last_error=True)
    kernel.VirtualAlloc.argtypes = [c.c_void_p,c.c_size_t,c.c_uint32,c.c_uint32]
    kernel.VirtualAlloc.restype = c.c_void_p
    kernel.VirtualFree.argtypes = [c.c_void_p,c.c_size_t,c.c_uint32]
    kernel.VirtualProtect.argtypes = [c.c_void_p,c.c_size_t,c.c_uint32,c.POINTER(c.c_uint32)]
    kernel.GetCurrentProcess.restype = c.c_void_p
    kernel.ReadProcessMemory.argtypes = [c.c_void_p,c.c_void_p,c.c_void_p,c.c_size_t,c.POINTER(c.c_size_t)]
    kernel.FlushInstructionCache.argtypes = [c.c_void_p,c.c_void_p,c.c_size_t]
    process = kernel.GetCurrentProcess()
    dll = FIXTURES/('PBZBridge-compat.dll' if variant=='patched' else 'PBZBridge.dll')
    pe = pefile.PE(str(dll))
    image = pe.get_memory_mapped_image()
    allocation = kernel.VirtualAlloc(None,pe.OPTIONAL_HEADER.SizeOfImage,0x3000,0x40)
    assert allocation, f'VirtualAlloc: {c.get_last_error()}'
    c.memmove(allocation,image,len(image))
    calls = 0
    fail_on_call = 0
    callback_type = c.WINFUNCTYPE(c.c_bool,c.c_void_p,c.c_void_p,c.c_size_t)

    @callback_type
    def safe_read(source,destination,size):
        nonlocal calls
        calls += 1
        if calls == fail_on_call: return False
        count = c.c_size_t()
        return bool(kernel.ReadProcessMemory(process,source,destination,size,c.byref(count))) and count.value==size

    # Replace just the safe-read helper in this private test allocation.
    callback_address = c.cast(safe_read,c.c_void_p).value
    thunk = b'\x48\xb8'+struct.pack('<Q',callback_address)+b'\xff\xe0'
    c.memmove(allocation+SAFE_READ_RVA,thunk,len(thunk))
    kernel.FlushInstructionCache(process,allocation,len(image))
    decoder = c.WINFUNCTYPE(c.c_size_t,c.c_void_p,c.POINTER(c.c_void_p))(allocation+CLASSIFIER_RVA)
    executed = 0
    groups = {}

    def check(name,source,expected_size,expected_target=None,fail_read=0):
        nonlocal calls,fail_on_call,executed
        calls,fail_on_call = 0,fail_read
        destination = c.c_void_p(0x10203040)
        size = decoder(source,c.byref(destination))
        assert size==expected_size, f'{variant}/{name}: size {size}, expected {expected_size}'
        if size:
            assert (destination.value or 0)==expected_target, f'{variant}/{name}: wrong target'
        executed += 1
        group = name.split('/')[0]
        groups[group] = groups.get(group,0)+1

    def entry_blob(blob):
        storage = c.create_string_buffer(160)
        address = c.addressof(storage)+48
        c.memmove(address,blob,len(blob))
        return storage,address

    rng = random.Random(20261205)
    try:
        for i in range(128):
            target = rng.getrandbits(63)
            for displacement in (0,127,-127):
                storage,address = entry_blob(b'\xe9'+struct.pack('<i',displacement)+b'\x90'*16)
                check(f'e9/{i}/{displacement}',address,5,address+5+displacement)
            for displacement in (0,18,-22):
                storage,address = entry_blob(b'\xff\x25'+struct.pack('<i',displacement)+b'\x90'*32)
                c.memmove(address+6+displacement,struct.pack('<Q',target),8)
                check(f'ff25/{i}/{displacement}',address,14 if displacement==0 else 6,target)
            short = b'\x48\xb8'+struct.pack('<Q',target)+b'\x50\xc3'
            normal = bytes.fromhex('48 8d 64 24 80 50 48 b8')+struct.pack('<Q',target)+bytes.fromhex('48 87 04 24 c2 80 00')
            for name,blob,expected in [('inplace_short',short,12),('inplace',normal,23)]:
                storage,address = entry_blob(blob+b'\x90'*32)
                check(f'{name}/{i}',address,expected if variant=='patched' else 0,target)

        for name,blob,fixed in [
            ('reject_short',short,(0,1,10,11)),
            ('reject_inplace',normal,tuple(range(8))+tuple(range(16,23))),
        ]:
            for index in fixed:
                for bit in range(8):
                    corrupted = bytearray(blob)
                    corrupted[index] ^= 1 << bit
                    storage,address = entry_blob(bytes(corrupted)+b'\x90'*32)
                    check(f'{name}/{index}/{bit}',address,0)
        for i,blob in enumerate([
            b'\x90'*32,b'\xc3'*32,
            bytes.fromhex('48 b8')+struct.pack('<Q',target)+bytes.fromhex('ff e0')+b'\x90'*20,
            bytes.fromhex('ff 15')+b'\0'*30,
        ]):
            storage,address = entry_blob(blob)
            check(f'reject_unknown/{i}',address,0)
        for i,source in enumerate([None,1]):
            check(f'invalid_address/{i}',source,0)
        for name,blob in [('inplace',normal),('ff25',b'\xff\x25'+b'\0'*16)]:
            storage,address = entry_blob(blob+b'\x90'*32)
            for fail in (1,2):
                check(f'failed_read/{name}/{fail}',address,0,fail_read=fail)

        guard = kernel.VirtualAlloc(None,0x2000,0x3000,0x04)
        assert guard
        old = c.c_uint32()
        assert kernel.VirtualProtect(guard+0x1000,0x1000,0x01,c.byref(old))
        try:
            edge = guard+0x1000-14
            c.memmove(edge,normal[:14],14)
            check('guard_page/inplace_tail_unreadable',edge,0)
            check('guard_page/initial_read_crosses_page',edge+1,0)
            # Valid E9 at the same boundary remains accepted.
            c.memmove(edge,b'\xe9'+struct.pack('<i',-17)+b'\x90'*9,14)
            check('guard_page/e9_readable',edge,5,edge+5-17)
        finally:
            kernel.VirtualFree(guard,0,0x8000)
    finally:
        kernel.VirtualFree(allocation,0,0x8000)
    return dict(variant=variant,passed=executed,groups=groups,
                scope='isolated native decoder only; no game, trainer startup, DLL initialization or external process writes')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--worker',choices=['original','patched'])
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(worker(args.worker),ensure_ascii=False))
        return
    results = []
    for variant in ('original','patched'):
        process = subprocess.run([sys.executable,'-X','utf8',str(Path(__file__).resolve()),'--worker',variant],
                                 text=True,capture_output=True,encoding='utf-8',timeout=60)
        if process.returncode:
            raise RuntimeError(f'{variant} worker failed ({process.returncode}): {process.stdout}\n{process.stderr}')
        results.append(json.loads(process.stdout))
    report = dict(status='PASS',total_native_cases=sum(r['passed'] for r in results),variants=results,
                  game_validation='NOT PART OF THESE OFFLINE TESTS',
                  full_trainer_and_protected_module_startup='NOT TESTED')
    (FIXTURES/'decoder-results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report,ensure_ascii=False))


if __name__=='__main__':
    main()
