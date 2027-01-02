"""Follow published numeric state into consumers and compare the observed timeline."""
import ctypes as C
import tempfile

from cold_check import Cold,handoff,load,write
from monitor_session import (ROOTS,Return,CurrentFields,BootRecipient,Account,Firmware,Transfer,
                             GlobalImage,GlobalObserve,compile_session,execute,summary)
from monitor_cpu_inventory_check import decoded
from monitor_session_check import compare_startup

LIVE=handoff.LIVE


def readback(fn,state):
    image=GlobalImage()
    assert not fn.cold_globals(C.byref(state.txm),None,None,GlobalObserve(),None,C.byref(image))
    transfer=Transfer()
    landing=Cold()
    assert not fn.resume_global(C.byref(image),C.byref(landing),C.byref(transfer))
    assert bytes(landing.log)==bytes(state.txm.cold.log)
    assert (landing.table,landing.entries)==(state.txm.cold.table,state.txm.cold.entries)
    assert landing.config[8:24]==state.txm.cold.config[8:24]
    before=bytes(landing)
    # Remove one byte of the eight-byte command pointer from the private
    # write mask. An incomplete consumer must preserve its prior destination.
    image.written[192+3]=0
    assert fn.resume_global(C.byref(image),C.byref(landing),C.byref(transfer))==1
    assert transfer.status==1 and transfer.missing==0x10670 and transfer.width==8
    assert bytes(landing)==before
    return dict(recovered_log_table_and_anchors=True,partial_transfer_rejected=True,
                prior_recipient_preserved=True)


def compare(fn,name):
    global_writes=[]
    returns=[]
    runs=[]
    def event(kind,count):
        if runs and runs[-1]['kind']==kind:
            runs[-1]['count']+=count
        else:
            runs.append(dict(kind=kind,count=count))
    def progress(_,kind,count):
        event({1:'return',2:'tree'}[kind],count)
    def store(_,pc,at,n,value):
        global_writes.append([pc,at,n,value])
        event('store',1)
    def request(_,p,a,b,c,before):
        returns.append((len(global_writes),before,[p,a,b,c]))
    tail,fields,ap,account=Return(),CurrentFields(),BootRecipient(),Account()
    firmware=Firmware() if name=='handoff' else None
    state,_,_,_=execute(fn,name,tail=tail,current_fields=fields,ap=ap,firmware=firmware,
            account=account,observe_account=request,capture_state=True,observe_global=store,
            observe_progress=progress)
    assert not state.failed,('session',name,state.failed)
    assert state.transfer.status==0 and (state.transfer.reads,state.transfer.bytes)==(15,98)
    assert state.command.stage==4 and not state.command.publication.published
    assert state.command.pointer==state.command.length.address==state.txm.cold.log.bootargs
    assert (state.command.length.length,state.command.length.vectors)==(16,2)
    assert (state.command.reads,state.command.bytes)==(5,65)
    expected=load(LIVE/'txm-boot-globals'/(name+'-local.json'))['stores']
    assert global_writes==expected,('numeric stores',name,len(global_writes))
    caller=load(LIVE/'txm-startup-account'/(name+'.json'))
    assert [r[2] for r in returns]==[r[1:] for r in caller['calls']]
    assert [r[1] for r in returns]==[caller['account_before']]+[e[2] for e in caller['events'][:-1]]
    assert [r[0] for r in returns]==list(range(len(expected)-len(returns),len(expected)))
    assert [account.extent.base,account.extent.capacity,account.extent.length]==caller['descriptor']
    assert state.globals.stop==account.stop==0x1cfa0
    assert state.runtime_writes.log.completed==state.startup.runtime.state.completed==4
    assert bytes(state.runtime_writes.bytes)==bytes(state.layout.bytes)
    assert state.txm.cold.log.completed==2
    if firmware:
        oracle=load(LIVE/'txm-boot-timeline/compact.json')
        assert runs==oracle['runs'],('interleaved timeline',runs)
        assert state.firmware_writes.log.completed==firmware.diagnostic.state.completed==3
        assert bytes(state.firmware_writes.bytes)==bytes(firmware.layout.bytes)
        assert state.runtime_writes.identity==1 and state.firmware_writes.identity==2
    inventory=load(LIVE/'monitor-cpu-inventory/compact.json')['phases'][name]
    assert state.inventory.completed==inventory['completed']
    rows=state.declarations[:state.inventory.completed]
    assert [decoded(row) for row in rows]==inventory['rows']
    current=[d for d in rows if d.node==state.cpu.node]
    assert len(current)==1 and current[0].cpu_id==state.cpu.cpu_id and current[0].state==state.cpu.state
    assert current[0].reg==state.cpu.affinity
    assert state.inventory.cpus_end-state.inventory.cpus==inventory['cpu_subtree_bytes']
    result=summary(name,state,tail,firmware,ap,fields,account=account)
    return dict(phase=name,status='PASS_CONNECTED_STATE',metadata=compare_startup(state,name),
        transfer=result['txm_globals']['transfer'],command=result['command_diagnostic'],
        registration_matches_current_node=True,declared_cpus=len(rows),online_cpus=None,
        ordered_numeric_stores=len(global_writes),requests=len(returns),descriptor_bytes=24,
        runtime_diagnostic=result['txm']['runtime_diagnostic']['numeric_writes'],
        firmware_diagnostic=result['firmware_diagnostic']['numeric_writes'] if firmware else None,
        guest_interleaving_compared=bool(firmware),runs=runs,**readback(fn,state))


def partial_metadata(fn):
    # The guest read the length first. Withhold the first byte of the last
    # address read, leaving every prior startup write and both logs intact.
    case=load(ROOTS['handoff']/'input.json.gz')
    tree=next(row['base'] for row in case['plan']['rows'] if row['name']=='DeviceTree')
    guest=load(LIVE/'txm-startup-metadata/handoff.json')['target']
    pc,offset,width=guest['reads'][-1]
    writes=[]
    def observe(_,pc,at,n,value):
        writes.append([pc,at,n,value])
    state,_,_,_=execute(fn,'handoff',tail=Return(),current_fields=CurrentFields(),ap=BootRecipient(),
                        account=Account(),capture_state=True,observe_global=observe,
                        omit_range=(tree+offset,1))
    meta=state.startup.metadata
    assert state.startup.status==1 and meta.lookup.stop==pc,('metadata gap',state.failed,
        state.startup.status,hex(meta.lookup.stop),state.globals.writes)
    assert meta.lookup.width==width and meta.lookup.missing==state.origin.tree_va+offset
    assert meta.range.bytes==guest['calls'][1] and not meta.range.physical
    assert state.failed==(8|128) and not state.attempted&(2048|4096)
    assert (state.globals.writes,state.globals.metadata_writes,state.globals.account_writes)==(47,9,0)
    assert writes==load(LIVE/'txm-boot-globals/handoff-local.json')['stores'][:47]
    assert state.globals.stop==pc and state.command.length.length==16
    assert state.kernel.published and state.runtime_writes.log.completed==4
    return dict(withheld_bytes=1,prior_stores=len(writes),metadata_writes=state.globals.metadata_writes,
        preserved_length=meta.range.bytes,failed_read_width=width,caller_started=False,
        whole_tree_incomplete=True,command_length=state.command.length.length,
        runtime_messages=state.runtime_writes.log.completed)


if __name__=='__main__':
    out=LIVE/'monitor-connected'
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        partial=partial_metadata(fn)
        print('PASS_PARTIAL_METADATA',partial,flush=True)
        cases=[]
        for phase in ('constructor','handoff'):
            report=compare(fn,phase)
            print(phase,report['status'],report['transfer'],report['command'],flush=True)
            cases.append(report)
    write(out/'compact.json',dict(status='PASS_CONNECTED_STATE',cases=cases,partial_metadata=partial,
        scope='Offline software inputs. Interleaving oracle is the handoff guest. No page service effects.'))
