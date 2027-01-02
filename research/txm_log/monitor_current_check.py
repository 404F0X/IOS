"""Check the current CPU's three stores against each actor's prior original run."""
import tempfile

from cold_check import load,write,handoff
from monitor_session import (Return,CurrentFields,BootRecipient,compile_session,
                             execute,summary,ROOT,HANDOFF)
from monitor_session_check import compare_startup

REFERENCES={'constructor':ROOT/'tail/return','handoff':HANDOFF/'exit'}


def compare(fn,name):
    events,reads=[],[]
    def observer(_,mode,pc,va,pa,n,v):
        events.append((bool(mode),pc,va,pa,n,v.to_bytes(8,'little')[:n]))
    tail,fields,ap=Return(),CurrentFields(),BootRecipient()
    state,_,actions,requests=execute(fn,name,tail=tail,ap=ap,current_fields=fields,
                                    observer=observer,observe_cpu=reads.append)
    stage=fields.update.result
    assert not state.failed,(state.failed,state.publication.stage,stage.status,hex(stage.stop),
                             len(reads),len(events),ap.status)
    assert not requests and actions==91 and tail.result.returned
    assert stage.stop==tail.result.stop+(0x75de8-0x75d54)
    assert stage.writes==3 and not stage.reads and stage.actions==6
    assert state.publication.stores==107 and len(events)==607
    assert fields.record==state.prefix.entry.x[8]==state.cpu.record==state.slots[0].record
    assert state.cpu.slot==state.cpu.cpu_id==0
    assert state.cpu.state==b'waiting'
    assert (fields.byte410,fields.byte438,fields.word440)==(4,5,0)
    assert [(a-fields.record,n) for _,_,a,_,n,_ in events[-3:]]==[(0x410,1),(0x440,8),(0x438,1)]
    assert tail.frame.sp==fields.update.frame.sp
    assert fields.update.frame.known_mask & 0x300==0x300
    assert fields.update.frame.x[8]==fields.record and fields.update.frame.x[9]==5
    assert state.kernel.published and state.kernel.source==ap.copy.copy.value+0xd0
    assert all(state.txm.cold.config[i]==state.kernel_config[i] for i,b in enumerate(state.kernel_written) if b)
    # Original results become available to the comparison only after C returns.
    target=load(REFERENCES[name]/'target.json.gz')
    projection=lambda rows:[(e['pc'],e['word'],e['physical'],e['value']) for e in rows]
    assert len(reads)==6 and projection(reads)==projection(target['architecture_events'][:6])
    original=[]
    for row,translation in zip(target['accesses'][:3],target['translated_accesses'][:3],strict=True):
        mode,pc,va,width,raw=row
        original.append((mode=='w',pc,va,translation['PA'],width,bytes.fromhex(raw)))
    assert original==events[-3:]
    report=summary(name,state,tail,ap=ap,current_fields=fields)
    report.update(startup_reference=compare_startup(state,name),cpu_read_order_equal=True,
                  current_store_order_equal=True,preserved_sp=True,producer_accesses=len(events))
    print(name,report['cpu'],report['monitor_stores'],flush=True)
    return report


if __name__=='__main__':
    out=handoff.LIVE/'monitor-current-fields'
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        for name in REFERENCES:
            dest=out/(name+'.json')
            if not dest.exists():
                row=compare(fn,name)
                write(dest,dict(status='PASS_MONITOR_CURRENT_FIELDS',session=row,
                    scope='End before the following architecture writes. Only current CPU software state.'))
    print('PASS_MONITOR_CURRENT_FIELDS')
