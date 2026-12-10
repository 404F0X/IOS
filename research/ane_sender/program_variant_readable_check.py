"""Compare readable T8132 state production with the accepted new target trace.

Uses the recorded initial source and two preceding writer stages. No target
machine-code path or old business case is executed again.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess

from initializer_got import loader
from program_variant import B, PROPERTY, STACK


def check(kernel,artifact_root,config_checkpoint,output):
    config=json.loads(config_checkpoint.read_text())
    reference=Path(config['source_checkpoint'])
    if config.get('source_reference_kind')=='checkpoint-relative':
        reference=config_checkpoint.parent/reference
    source=json.loads(reference.read_text())
    original={int(r['address'],16)+k:v for r in source['ram']
              for k,v in enumerate(bytes.fromhex(r['data']))}
    memory=dict(original)
    memory.update({STACK+k:0xcc for k in range(0x8000)})
    # The actual OSData-return input is retained in the accepted overlay.
    expected=dict(original)
    for r in config['ram_overlay']:
        expected.update({int(r['address'],16)+k:v for k,v in enumerate(bytes.fromhex(r['data']))})
    memory.update({PROPERTY+k:expected[PROPERTY+k] for k in range(4)})
    for stage in config['stages'][:2]:
        for row in stage['accesses']:
            if row[0]=='w':
                memory.update({row[2]+k:v for k,v in enumerate(bytes.fromhex(row[4]))})
    target=config['stages'][2]['accesses']
    _,_,_,image,_=loader(kernel,artifact_root)
    accesses=[]
    Read=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint)
    Write=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint)
    @Read
    def read(context,address,destination,width):
        value=(bytes(memory[address+k] for k in range(width))
               if all(address+k in memory for k in range(width)) else image.read(address,width))
        C.memmove(destination,value,width)
        accesses.append(('r',address,value))
        return 1
    @Write
    def write(context,address,value,width):
        data=C.string_at(value,width)
        memory.update({address+k:v for k,v in enumerate(data)})
        accesses.append(('w',address,data))
        return 1
    class Bus(C.Structure):
        _fields_=[('context',C.c_void_p),('read',Read),('write',Write)]
    class Request(C.Structure):
        _fields_=[('type_view',C.c_uint64),('bytes',C.c_uint64)]
    output.mkdir(parents=True,exist_ok=True)
    library=output/'readable.so'
    subprocess.run(['cc','-shared','-fPIC','-std=c11','-O2','-Wall','-Wextra','-Werror',
                    str(Path(__file__).with_name('program_variant.c')),'-o',str(library)],check=True)
    function=C.CDLL(str(library.resolve())).ane_t8132_config_prefix
    function.argtypes=[C.POINTER(Bus),C.c_uint64,C.POINTER(Request)]
    function.restype=C.c_int
    bus,request=Bus(None,read,write),Request()
    assert function(C.byref(bus),int(config['driver'],16),C.byref(request))==1
    flatten=lambda rows:[(kind,address+k,value) for kind,address,data in rows
                         for k,value in enumerate(data)]
    ordered=[(r[0],r[2],bytes.fromhex(r[4])) for r in target if r[0] in ('r','w')]
    assert flatten(accesses)==flatten(ordered),'all ordered read/write bytes'
    assert memory==expected,'all persistent own RAM'
    assert (request.type_view,request.bytes)==(int(config['frame']['x'][0],16),int(config['frame']['x'][1],16))
    report=dict(status='PASS',cases=1,implementation='readable T8132 config prefix',
        comparisons='all persistent own RAM, all ordered read/write bytes, typed allocation request',
        writes=sum(r[0]=='w' for r in accesses),source_trace=str(config_checkpoint),
        target_instructions_reexecuted=0,configuration_complete=False,consumer_resumed=False)
    (output/'readable-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','artifact-root','config-checkpoint','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    check(**vars(parser.parse_args()))
