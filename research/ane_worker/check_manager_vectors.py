"""One bounded regression for the two newly needed nonzero MOVI encodings."""
import argparse
import ctypes
import json
from pathlib import Path
import check as worker
from machine import WorkerState


def check(payload,artifact_root,map_directory,output):
    raw=payload.read_bytes()
    abi=worker.handler_adapter.load_abi(artifact_root)
    results=[]
    for pc,width in ((0x25A50,16),(0x25ACC,8)):
        frame=abi.Frame()
        frame.pc=pc
        ctypes.memset(ctypes.addressof(frame.q),0xA5,ctypes.sizeof(frame.q))
        bus=worker.WorkerMemory(raw)
        stop=worker.handler_adapter.run(bus,WorkerState(0,0,0,0,0,0,0),frame,artifact_root=artifact_root,
                                        map_directory=map_directory,boundary=pc+4)
        expected=bytes([1]*width+[0]*(16-width))
        assert frame.error==0 and frame.pc==pc+4 and bytes(frame.q)[:16]==expected,(stop,hex(frame.pc))
        assert bytes(frame.q)[16:]==bytes([0xA5])*(len(bytes(frame.q))-16)
        results.append(dict(pc=hex(pc),word=raw[pc+0x4000:pc+0x4004].hex(),vector=expected.hex()))
    output.mkdir(parents=True,exist_ok=True)
    (output/'vector-checks.json').write_text(json.dumps(dict(status='PASS',cases=1,forms=results),indent=2)+'\n')
    print(json.dumps(dict(status='PASS',cases=1,forms=2)))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('payload','artifact-root','map-directory','output'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    check(a.payload,a.artifact_root,a.map_directory,a.output)
