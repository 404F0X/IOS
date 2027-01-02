"""Active IRQ accounting on new, explicitly serialized timer function ABIs."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_timer_check as base

ACCOUNT=0x5e0000
EXTRA=((0xa4a98,0xa4ba8),(0xa52d0,0xa52ec),(0xa57ec,0xa5810),
       (0xa54d4,0xa54e0),(0xa5634,0xa563c))

def active_target():
    # Reuse the exact finite function executor. Its two accounting external
    # stops now enter original bound code; the next real trace service remains
    # a strict call boundary. No instruction bytes are replaced.
    source=inspect.getsource(base.target)
    old='if pc in (0x96bd4,0x946ac,0x94700,0x96ba4):'
    assert source.count(old)==1
    source=source.replace(old,'if pc in (0x96bd4,0x96ba4,0xa4b40):')
    old='status=4;missing={0x96bd4:0x9cd18,0x946ac:0xa52d0,0x94700:0xa57ec,0x96ba4:0x9f270}[pc];break'
    assert source.count(old)==1
    source=source.replace(old,'status=4;missing={0x96bd4:0x9cd18,0x96ba4:0x9f270,0xa4b40:0xa4880}[pc];break')
    namespace=dict(vars(base));exec(compile(source,__file__+':existing-finite-executor','exec'),namespace)
    return namespace['target']

def plans():
    init=base.command(1)
    def adjust(requested,samples):return base.method(0x99a9c,requested,counter=samples)
    return [
        dict(name='continuous-active-accounting',total=5,count=6,calls=[init,
             adjust(2000,[100,110,112,120]),adjust(3000,[130,140,142,150])]),
        dict(name='counter-and-accounting-u64-wrap',total=base.MASK-7,count=base.MASK,
             calls=[init,adjust(0,[base.MASK-10,base.MASK-5,base.MASK-4,3])]),
        dict(name='zero-start-sentinel',total=7,count=2,calls=[init,adjust(5,[0,1,2,3])]),
        dict(name='suppressed-trace',trace=1,suppress=1,calls=[init,adjust(100,[100,110,112,130])]),
        dict(name='trace-event-at-irq-start',trace=1,phase=0,stamp=90,calls=[init,adjust(100,[100,110])]),
        dict(name='trace-event-after-accounting-end',trace=1,phase=1,stamp=90,
             calls=[init,adjust(100,[100,110,112,130,140])]),
        dict(name='missing-entry-count',missing=[(ACCOUNT+0x38,8)],calls=[init,adjust(100,[100])]),
        dict(name='missing-accumulated-ticks',missing=[(ACCOUNT+0x28,8)],
             calls=[init,adjust(100,[100,110,112,130])]),
        dict(name='missing-update-indicator',missing=[(0x50ab09,1)],
             calls=[init,adjust(100,[100,110,112,130])]),
        dict(name='missing-trace-control',missing=[(0x50acb1,1)],calls=[init,adjust(100,[100])]),
        dict(name='counter-exhaustion-with-live-start',calls=[init,adjust(100,[100])]),
    ]

def initial_memory(raw,image,plan):
    memory=base.seed(raw,image)
    def put(a,n,v):memory.update(enumerate(v.to_bytes(n,'little'),a))
    memory.update({ACCOUNT+j:0xcc for j in range(0x40)})
    put(0x50ab18,8,ACCOUNT)
    put(ACCOUNT+0x20,8,0);put(ACCOUNT+0x28,8,plan.get('total',0));put(ACCOUNT+0x38,8,plan.get('count',0))
    put(0x50ab09,1,0)
    put(0x50acb1,1,plan.get('trace',0));put(0x50acb6,1,plan.get('suppress',0))
    put(0x50acb5,1,plan.get('phase',0));put(0x50acc0,8,plan.get('stamp',0))
    for address,n in plan.get('missing',[]):
        for a in range(address,address+n):memory.pop(a,None)
    return memory

def nonstack(rows):
    return {a:b for a,b in base.unpack(rows).items()if not base.STACK<=a<base.STACK+0x10000}

def compare(actual,model,memory,model_memory,label):
    assert memory==model_memory,(label,'RAM',[(hex(a),memory.get(a),model_memory.get(a))for a in set(memory)|set(model_memory)if memory.get(a)!=model_memory.get(a)][:16])
    assert base.flatten(actual['writes'])==base.flatten(model['writes']),(label,'ordered nonstack writes')
    for key in ('status','stop','missing','missing_size','daif','counter_reads','frequency_reads'):
        assert actual[key]==model[key],(label,key,actual[key],model[key])
    if actual['status']==0:assert actual['value']==model['value'],(label,'X0')
    if actual['status']==4 and actual['stop']==0xa4b40:
        assert actual['value']==model['external_arg0'],(label,'trace event argument')

def cached_baseline(lib,parent,output):
    saved=base.load_json(parent/'checks.json');rows=[]
    for row in saved['rows']:
        actual=base.load_json(parent/row['target'])
        model_memory=nonstack(actual['initial_ram'])
        model=base.reference(lib,model_memory,actual['function_ABI'],actual['initial_daif'],actual['frequency'])
        base.save(output/(row['case']+f'-{row["call"]:02d}.json'),model)
        compare(actual,model,nonstack(actual['ram_overlay']),model_memory,('cached-C-only',row['case'],row['call']))
        rows.append(dict(case=row['case'],call=row['call'],guest_instructions=0))
    return rows

def field(memory,a,n):
    return hex(int.from_bytes(bytes(memory[a+j]for j in range(n)),'little'))if all(a+j in memory for j in range(n))else None

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--payload',type=Path,required=True)
    parser.add_argument('--baseline',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
    if(args.output/'checks.json').exists():
        saved=base.load_json(args.output/'checks.json')
        if saved['status']=='PASS_ACTIVE_TIMER_ACCOUNTING':print(json.dumps(saved['summary'],indent=2));return
    base.save(args.output/'experiment.json',dict(hypothesis='Original timer IRQ helpers execute real accounting start/count/end accumulation with exact ordering and strict dependencies',
        active_pointer=hex(ACCOUNT),frequency=48000001,DAIF=0,
        input_origin='new serialized software function ABI; explicit accounting fields, trace controls, finite counter sequences; no prior Bus/object state',
        native_clock_known=False,plans=plans(),old_guest_replayed=0))
    raw=args.payload.read_bytes();image=base.macho(raw);cs=base.Cs(base.CS_ARCH_ARM64,base.CS_MODE_ARM)
    code={};words=[]
    for start,end in base.RANGES+EXTRA:
        for ins in cs.disasm(base.read_va(raw,image['segments'],start,end-start),start):
            code[ins.address]=bytes(ins.bytes);words.append([hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str])
    base.save(args.output/'source.json',dict(uuid=image['uuid'],words=words,
        scope='946ac->a52d0/a4a98 and94700->a57ec/a4b74->94704/a4a98',
        object_fields={'0x20':'adjusted IRQ entry timestamp; zero sentinel','0x28':'accumulated unsigned ticks','0x38':'entry count'},
        globals={'0x50ab18':'active object pointer','0x50ab09':'byte update indicator','0x50acb1':'trace enabled','0x50acb5':'last trace phase','0x50acb6':'trace suppressed','0x50acc0':'trace baseline ticks'},
        native_inputs_imported=0,concurrency='serialized single PE; no concurrent object mutation; update indicator is not modeled as a lock'))
    library=args.output/'reference.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(base.HERE/'mmu_runtime_timer.c'),'-o',str(library)],check=True)
    lib=C.CDLL(str(library.resolve()))
    lib.runtime_timer_reference.argtypes=[base.U]*7+[base.READ,base.WRITE,base.ARCH,C.c_void_p,C.POINTER(base.Result)]
    lib.runtime_timer_reference.restype=C.c_int
    baseline_rows=cached_baseline(lib,args.baseline,args.output/'cached-baseline-C-only')
    execute=active_target();rows=[];instructions=0
    for plan in plans():
        memory=initial_memory(raw,image,plan);model_memory=dict(memory);daif=0
        for index,call in enumerate(plan['calls']):
            path=args.output/plan['name']/f'{index:02d}-target.json.gz'
            if path.exists():
                actual=base.load_json(path)
                assert nonstack(actual['initial_ram'])==memory,(plan['name'],index,'cached ancestor input')
                if actual['status']==5 and actual['missing']in code:
                    base.save(path.with_name(f'{index:02d}-codegap-{actual["missing"]:x}.json.gz'),actual)
                    actual=execute(code,memory,call,daif,48000001,resume=actual)
                    base.save(path,dict(function_ABI=call,initial_daif=daif,frequency=48000001,native_clock=False,**actual))
                else:memory=nonstack(actual['ram_overlay'])
            else:
                actual=execute(code,memory,call,daif,48000001)
                base.save(path,dict(function_ABI=call,initial_daif=daif,frequency=48000001,native_clock=False,**actual))
            model=base.reference(lib,model_memory,call,daif,48000001)
            base.save(path.with_name(f'{index:02d}-reference.json'),model)
            compare(actual,model,memory,model_memory,(plan['name'],index))
            base.save(path.with_name(f'{index:02d}-checks.json'),dict(status='PASS_ACTIVE_TIMER_CALL'))
            daif=actual['daif'];instructions+=len(actual['trace'])
            rows.append(dict(case=plan['name'],call=index,status=actual['status'],stop=hex(actual['stop']),
                instructions=len(actual['trace']),counter_reads=actual['counter_reads'],
                start=field(memory,ACCOUNT+0x20,8),total=field(memory,ACCOUNT+0x28,8),count=field(memory,ACCOUNT+0x38,8),
                update=field(memory,0x50ab09,1),phase=field(memory,0x50acb5,1),DAIF=hex(daif),target=str(path.relative_to(args.output))))
    summary=dict(new_cases=len(plans()),new_function_calls=len(rows),new_original_instructions=instructions,
        cached_baseline_C_comparisons=len(baseline_rows),old_guest_replayed=0,main_runtime_guest_invocations=0,
        native_clock_known=False,next_external_trace_call='a4b40->a4880')
    base.save(args.output/'checks.json',dict(status='PASS_ACTIVE_TIMER_ACCOUNTING',summary=summary,rows=rows,cached_baseline_C_only=baseline_rows))
    print(json.dumps(summary,indent=2))

if __name__=='__main__':main()
