"""Check the saved second-extent registration tail, without guest replay."""
from __future__ import annotations
import argparse,ctypes as C,json,subprocess
from pathlib import Path
import mmu_runtime_configuration as m

U=C.c_uint64
FIELDS='heap base length sentinel free_head stop missing missing_size'.split()
class Reference(C.Structure):_fields_=[(name,U)for name in FIELDS]


def check(args):
    p=m.pool;source=p.read(args.parent/'source.json');names=source['configuration_stages']
    chosen=None
    for index,name in enumerate(names):
        target=p.read(args.parent/(name+'.json.gz'))
        if target['initial_frame']['pc']=='0x936a8':
            ram=m.boot.unpack(target['initial_ram'])
            if 0x510000 in ram:chosen=index,name,target;break
    assert chosen is not None,'new second-extent target not produced'
    index,name,first=chosen;args.output.mkdir(parents=True,exist_ok=True)
    p.write(args.output/'experiment.json',dict(
        hypothesis='the same generic boundary-tag algorithms predict the retained high-VA second extent, including links to the existing low static free list',
        expected='all nonstack committed writes through99f98 return to9f2e8 match the saved original execution; no new guest run',
        initial_target=str((args.parent/(name+'.json.gz')).resolve()),parent_guest_replay=0,
        scope='registration tail only, before outer wrapper lock release and method heap initialization'))
    actual=[];cut=None;used=[]
    for stage in names[index:]:
        target=p.read(args.parent/(stage+'.json.gz'));used.append(stage)
        for event in target['accesses']:
            pc=event[1]
            # First caller memory access after99f98 returns. Its MOV/BL
            # instructions before that access do not commit RAM writes.
            if 0x9f2e8<=pc<0x9f438:cut=dict(stage=stage,event=event);break
            if event[0]=='w'and not 0xdaa70<=event[2]<0xeba70:actual.append(event[2:])
        if cut:break
    assert cut,'saved execution has not returned to the actual9f2ac caller'
    p.write(args.output/'saved-original-prefix.json',dict(stages=used,cut=cut,ordered_nonstack_writes=actual,guest_instructions_executed=0))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_name('mmu_runtime_extent.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_extent_reference.argtypes=[C.POINTER(U),U,Read,Write,Backed,C.POINTER(Reference)]
    saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.parent,name)
    expected=m.boot.unpack(first['initial_ram']);initial=dict(expected);bus.bytes=expected;arch.restore(first['initial_architecture'])
    failures=[];writes=[]
    def read(address,width):
        try:return int.from_bytes(b''.join(bus.physical(bus.translate(address+j,'r'),1)for j in range(width)),'little')
        except Exception as exc:failures.append(('read',hex(address),repr(exc)));return 0
    def write(address,low,high,width):
        try:
            data=(low|(high<<64)).to_bytes(16,'little')[:width]
            for j,value in enumerate(data):
                pa=bus.translate(address+j,'w');assert pa in expected;expected[pa]=value
            writes.append([address,width,data.hex()])
        except Exception as exc:failures.append(('write',hex(address),repr(exc)))
    def backed(address,width):
        try:
            for j in range(width):bus.physical(bus.translate(address+j,'r'),1)
            return 1
        except KeyError:return 0
        except Exception as exc:failures.append(('backing',hex(address),repr(exc)));return 0
    registers=(U*31)(*(int(value,16)for value in first['initial_frame']['x']));reference=Reference()
    status=lib.runtime_extent_reference(registers,int(first['initial_frame']['sp'],16),Read(read),Write(write),Backed(backed),C.byref(reference))
    p.write(args.output/'C-prefix.json.gz',dict(status=status,failures=failures,
        reference={name:hex(getattr(reference,name))for name in FIELDS},ordered_writes=writes,ram_overlay=p.pack_overlay({},expected)))
    assert not failures,failures
    assert status==0 and reference.stop==0x9f2e8,(status,hex(reference.stop))
    assert writes==actual,('ordered registration writes',len(writes),len(actual),writes,actual)
    original=dict(initial)
    for address,width,data in actual:
        for j,value in enumerate(bytes.fromhex(data)):
            pa=bus.translate(address+j,'w');assert pa in original;original[pa]=value
    assert expected==original,'all physical RAM after committed nonstack registration writes'
    result=dict(status='PASS_SAME_RESET_SECOND_EXTENT_REGISTRATION',
        initial_target=name,stages=used,C={name:hex(getattr(reference,name))for name in FIELDS},
        C_complete_nonstack_RAM_equal=True,C_ordered_nonstack_writes=len(writes),
        scope='936a8 second extent sentinel through99f98 return9f2e8; excludes outer wrapper and later method heap',
        saved_original_cut=cut,parent_guest_replay=0,guest_instructions_executed=0,new_RAM_inputs=0,
        C_command=command)
    p.write(args.output/'checks.json',result);experiment=p.read(args.output/'experiment.json');experiment['result']=result;p.write(args.output/'experiment.json',experiment)
    print(json.dumps({key:value for key,value in result.items()if key!='C_command'},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key,default in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-configuration'),('output','../../ane-mmu-runtime-extent')]:p.add_argument('--'+key,type=Path,default=Path(default))
    check(p.parse_args())
