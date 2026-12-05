"""Prepare temporary fixtures from the user's original, then run native tests."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--input',type=Path,required=True,help='Pinned upstream original EXE, supplied by the user')
    args=parser.parse_args()
    if sys.platform!='win32' or struct.calcsize('P')!=8:
        parser.exit(1,'Native tests require Windows and 64-bit Python.\n')
    from compat_core import ROOT,unpack_original
    from compat_v2 import patch_bridge_v2
    *_,original=unpack_original(args.input.read_bytes())
    patched,*_=patch_bridge_v2(original)
    with tempfile.TemporaryDirectory(prefix='pbz-compat-tests-') as directory:
        fixtures=Path(directory)
        (fixtures/'PBZBridge.dll').write_bytes(original)
        (fixtures/'PBZBridge-compat.dll').write_bytes(patched)
        (fixtures/'PBZBridge-compat-v2.dll').write_bytes(patched)
        environment=os.environ.copy()
        environment['PBZ_COMPAT_TEST_ROOT']=str(fixtures)
        for script in ('test_decoder.py','test_installation.py'):
            subprocess.run([sys.executable,'-X','utf8',str(ROOT/'tests'/script)],
                           cwd=ROOT,env=environment,check=True,timeout=120)
        reports=[json.loads((fixtures/name).read_text(encoding='utf-8'))
                 for name in ('decoder-results.json','installation-results.json')]
        print(json.dumps({'status':'PASS','decoder_cases':reports[0]['total_native_cases'],
                          'installation_cases':reports[1]['total_cases'],
                          'scope':'isolated native functions and synthetic callbacks; no game process touched'},ensure_ascii=False))


if __name__=='__main__':
    main()
