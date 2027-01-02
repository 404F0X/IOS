"""Continue both private frames through the previously isolated timer return."""
import tempfile

from monitor_session import compile_session,execute,summary,Return,TAILS
from monitor_ap_input_check import COPIED
from cold_check import handoff,load,write


def run(fn,name):
    events=[]
    def observe(_,mode,pc,va,pa,n,v):
        events.append((bool(mode),pc,va,pa,n,v.to_bytes(8,'little')[:n]))
    tail=Return()
    state,space,actions,requests=execute(fn,name,tail=tail,observer=observe)
    assert not state.failed and tail.result.returned,(state.failed,tail.result.status,
        state.publication.stage,len(events),tail.result.reads)
    assert not requests and actions==85 and state.publication.stores==104
    assert tail.result.reads==8 and tail.result.writes==1 and len(events)==604
    target=load(TAILS[name]/'target.json.gz')
    reads=[]
    for row,path in zip(target['accesses'],target['translated_accesses'],strict=True):
        mode,pc,va,width,raw=row
        reads.append((mode=='w',pc,va,path['PA'],width,bytes.fromhex(raw)))
    assert events[-9:]==reads
    # The eight words read by the epilogue are exactly the bytes this
    # invocation stored before it started the device tree queries.
    saved=[(e[2],e[3],e[4],e[5]) for e in events[:8] if e[0]]
    restored=[(e[2],e[3],e[4],e[5]) for e in events[-8:] if not e[0]]
    assert len(saved)==8 and sorted(saved)==sorted(restored)
    assert reads[0][2]==state.publication.address+0x180
    frame=tail.frame
    known=[i for i in range(31) if frame.known_mask>>i&1]
    assert all(frame.x[i]==target['frame']['x'][i] for i in known)
    assert frame.sp_known and frame.sp==target['frame']['sp']==state.publication.exit.sp+64
    assert tail.result.stop==target['frame']['pc']
    if frame.nzcv_known: assert frame.nzcv==target['frame']['nzcv']
    assert all(state.kernel_config[i]==state.txm.cold.config[i] for i in COPIED|{0})
    assert state.kernel.published and state.txm.cold.stop==0x20894
    assert state.cpu.slot==state.cpu.cpu_id==0 and state.layout.count==64
    row=dict(**summary(name,state,tail),tail_instructions=target['instructions'],
             ordered_tail_accesses=len(reads),known_return_registers=len(known),
             stack_bytes_restored=sum(e[2] for e in restored),total_accesses=len(events),
             input_counter_is_native=False,matched_configuration_bytes=len(COPIED)+1)
    print(name,row['constructor_return'],row['known_return_registers'],flush=True)
    return row


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        cases={name:run(fn,name) for name in TAILS}
    out=handoff.LIVE/'monitor-return'
    out.mkdir(exist_ok=True)
    write(out/'checks.json',dict(status='PASS_PRIVATE_CONSTRUCTOR_RETURN',cases=cases,
          scope='Uses only the recorded software counter and the frame saved in this run. '
                'The earlier main caller and the post-return transitions are separate.'))
    print('PASS_PRIVATE_CONSTRUCTOR_RETURN')
