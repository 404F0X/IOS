"""Compare the reconstructed numeric writes with saved original TXM stores.

Private trace values stay in memory. The report contains counts and offsets.
The SPTM publication and TXM input are computed afresh by the C session.
"""
import ctypes as C
from pathlib import Path
import subprocess
import tempfile

from cold_check import U,I,Y,load,write,handoff
from monitor_session import Return,CurrentFields,BootRecipient,Account,compile_session,execute,Run,Startup

N=380
P=C.c_void_p
Observer=C.CFUNCTYPE(None,P,I,I,I,U)
WINDOWS=((0x10428,192),(0x10670,16),(0x12500,144),
         (0x5c364,8),(0x5cb90,8),(0x5cc28,12))


class Image(C.Structure):
    _fields_=[('bytes',Y*N),('written',Y*N),('writes',I),('bytes_stored',I),
              ('unique_bytes',I),('cold_writes',I),('metadata_writes',I),
              ('account_writes',I),('stop',I),('status',C.c_int)]


def build(tmp):
    source=Path(__file__).with_name('monitor_globals.c')
    dest=Path(tmp)/'globals.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',
                    str(source),'-o',str(dest)],check=True)
    lib=C.CDLL(str(dest))
    fn=lib.txm_monitor_globals
    fn.argtypes=[C.POINTER(Run),C.POINTER(Startup),C.POINTER(Account),Observer,P,C.POINTER(Image)]
    fn.read=lib.txm_monitor_global_read
    fn.read.argtypes=[C.POINTER(Image),I,P,C.c_size_t]
    return fn


def compare(session,fn,name):
    tail,fields,ap,account=Return(),CurrentFields(),BootRecipient(),Account()
    state,_,_,_=execute(session,name,tail=tail,current_fields=fields,ap=ap,account=account,
                       capture_state=True)
    assert not state.failed and state.txm.cold.stop==0x20894
    assert state.origin.known==511 and state.origin.status==0
    assert (state.field_result.completed,state.field_result.fields_read,
            state.field_result.evidence_used)==(10,50,3)
    assert sum(bool(v.evidence&8) for row in state.slot_fields for v in row.fields)==3
    assert (state.command.stage,state.command.length.length)==(4,16)
    saved=load(handoff.LIVE/'txm-boot-globals'/(name+'-local.json'))
    expected=saved['stores']
    actual=[]
    @Observer
    def observe(_,pc,offset,width,value):
        actual.append([pc,offset,width,value])
    image=Image()
    rc=fn(C.byref(state.txm),C.byref(state.startup),C.byref(account),observe,None,C.byref(image))
    assert rc==image.status==0,('status',rc,image.status)
    assert bytes(image)==bytes(state.globals),('session global image',name)
    if actual!=expected:
        index=next((i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b),
                   min(len(actual),len(expected)))
        raise AssertionError(('write sequence mismatch',name,index,len(actual),len(expected)))
    final={}
    for _,offset,width,value in expected:
        for i,b in enumerate(value.to_bytes(width,'little')):
            final[offset+i]=b
    mask=[]
    known=unknown=0
    for offset,size in WINDOWS:
        for j in range(size):
            at=offset+j
            out=Y(0xa5)
            rc=fn.read(C.byref(image),at,C.byref(out),1)
            if at in final:
                assert rc==1 and out.value==final[at],('byte mismatch',name,hex(at))
                known+=1
            else:
                assert rc==0 and out.value==0xa5,('unknown byte read',name,hex(at))
                unknown+=1
            mask.append(int(at in final))
    assert list(image.written)==mask and known==saved['unique_bytes']==image.unique_bytes==267
    assert image.writes==len(expected)==51
    assert image.bytes_stored==sum(n for _,_,n,_ in expected)
    assert (image.cold_writes,image.metadata_writes,image.account_writes)==(38,9,4)
    assert image.stop==0x1cfa0
    # A range containing both a known byte and unwritten padding fails as
    # a whole and preserves the recipient's buffer.
    mixed=(Y*2)(0xa5,0xa5)
    assert fn.read(C.byref(image),0x12500,mixed,2)==0 and bytes(mixed)==b'\xa5\xa5'
    return dict(source=name,status='PASS_MONITOR_GLOBALS',writes=image.writes,
                stored_bytes=image.bytes_stored,unique_bytes=known,unknown_bytes_rejected=unknown,
                cold_writes=image.cold_writes,metadata_writes=image.metadata_writes,
                account_writes=image.account_writes,stop=hex(image.stop),
                ordered_stores_equal=True,all_written_bytes_equal=True,
                unknown_reads_preserve_output=True,composed_globals_equal=True,
                boot_origin_known=state.origin.known,cpu_rows=state.field_result.completed,
                cpu_fields=state.field_result.fields_read,current_store_evidence=state.field_result.evidence_used,
                command_stage=state.command.stage,command_length=state.command.length.length)


def main():
    out=handoff.LIVE/'monitor-globals'
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        session=compile_session(tmp)
        fn=build(tmp)
        rows=[compare(session,fn,name) for name in ('constructor','handoff')]
    write(out/'compact.json',dict(status='PASS_MONITOR_GLOBALS',cases=rows,
          scope='Offline normal boot numeric stores. Saved original instructions are the comparison source.'))
    print('PASS_MONITOR_GLOBALS',[(r['source'],r['writes'],r['unique_bytes']) for r in rows],flush=True)


if __name__=='__main__':
    main()
