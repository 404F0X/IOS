"""Compare the private J717AP PE publications with the original XNU call and TXM."""
import json
import tempfile

from cold_check import write
from monitor_session import (Account,BootRecipient,CurrentFields,Firmware,Return,VM,
                             compile_session,execute,summary)
from monitor_cpu_first import cold_seed
from monitor_cpu_chosen_target import ROOT,TAIL,original


def compare(fn,target):
    events={6:[],7:[],8:[],9:[]}
    def observe(_,stage,write,pc,address,n,value):
        events[stage].append(('w' if write else 'r',pc,address,n,value.to_bytes(n,'little').hex()))
    ap,fw,tail,fields=BootRecipient(),Firmware(),Return(),CurrentFields()
    vm,account=VM.software_abi(),Account()
    state,*_=execute(fn,'handoff',tail=tail,ap=ap,firmware=fw,current_fields=fields,
                     vm=vm,account=account,capture_state=True,cpu_seed=cold_seed(),
                     project_rows=True,observe_names=observe)
    runtime,projected=state.runtime_identity,state.template_identity
    assert not state.failed and state.attempted&0x3000000==0x3000000, (
        hex(state.failed),hex(state.attempted),runtime.summary(),projected.summary())
    assert runtime.stage==5 and runtime.status==-3 and runtime.timing.required_property==1
    assert not runtime.timing.returned and not runtime.written and not runtime.name_events
    assert bytes(runtime.names)==b'\xcc'*48 and runtime.tree_size==state.platform.serialized==18832
    assert projected.tree_size==target['tree_bytes']==fw.file.consumed==299284
    assert fw.file.template_markers==target['markers']==86 and state.platform.capacity==311296
    assert projected.timing.returned and not projected.timing.clock.running_cpus
    assert projected.stage==9 and projected.written==3 and not projected.status
    assert projected.stop==target['stop'] and target['stack_restored']
    assert bytes(state.platform.boot_cpu)==target['cpu'] and target['cpu_words']==58
    assert bytes(ap.boot)==target['boot'] and bytes(ap.args)==target['args']
    for field in ('clock','soc','names','cursor'):
        expected,actual=target[field],bytes(getattr(projected,field))
        assert actual==expected,(field,[i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y])
    chosen=projected.chosen
    assert not runtime.chosen.written and not runtime.chosen.events
    assert chosen.node==target['node'] and chosen.written==15 and all(target['published'])
    for field,expected in zip(('debug','firmware','chip_id','memory_id'),target['outputs'],strict=True):
        assert bytes(getattr(chosen,field))==expected,('chosen field',field)
    assert chosen.firmware[-1]==0
    config=projected.config
    assert config.returned and config.sp==target['caller_sp'] and list(config.restored)==target['restored']
    assert config.restored[7]==target['returned_to'] and config.restored[5]==state.platform.boot
    assert config.parsed==3 and not config.found and config.root_lookup
    assert bool(config.fpga)==target['root_property_found']
    assert bytes(config.mask)==target['config'] and bytes(config.factor)==target['factor']
    library=projected.library
    assert library.published and library.source==config.restored[4]+0xd0==state.kernel.source
    assert bytes(library.written)==bytes(state.kernel_written) and sum(library.written)==125
    assert {i:library.data[i] for i,flag in enumerate(library.written) if flag}==target['published_config']
    assert all(library.data[i]==state.kernel_config[i] for i in target['published_config'])
    assert not runtime.library.published and not any(runtime.library.written)
    for stage,key,count in ((6,'name_events',projected.name_events),(7,'events',chosen.events),
                            (8,'tail_events',config.events),(9,'lib_events',library.events)):
        assert count==len(events[stage])==len(target[key]),(stage,count,len(target[key]))
        for i,(actual,expected) in enumerate(zip(events[stage],target[key],strict=True)):
            assert actual==expected,('PE event',stage,i,actual[:-1],expected[:-1])
    report=summary('handoff',state,tail,fw,ap,fields,vm,account)
    names=report['xnu_firmware_clock']
    assert names['target']=='J717' and names['model']==fw.file.model.decode()=='iPad16,3'
    assert fw.model.identity==2 and fw.model.found and not fw.status
    assert not report['xnu_ordinary_rows']['boot_cpu_selected']
    assert all(d.state==b'waiting' and not d.online_state for d in state.declarations)
    return dict(status='PASS_MONITOR_AP_COPY_PE_LIBSPTM',native_boot=False,
                source='handoff exit, separate J717AP template projection, software helper ABI',
                continuous_target_words=target['words'],target_tail=hex(TAIL),
                copy_words=target['copy_words'],inline_cpu_words=target['cpu_words'],
                callsite_words=3,pe_words=target['pe_words'],library_words=target['lib_words'],
                copy_bytes_equal=len(target['boot'])+len(target['args']),boot_cpu_bytes_equal=len(target['cpu']),
                library_bytes_equal=sum(library.written),library_accesses_equal=len(events[9]),
                returned_to=hex(target['returned_to']),stop=hex(target['stop']),
                target_epilogue_words=target['epilogue_words'],target_stack_restored=True,
                tail_words=target['tail_words'],tail_outer_accesses_equal=len(events[8]),
                restored_registers_equal=8,caller_sp_equal=True,argument_parser='semantic',
                clock_words=target['clock_words'],clock_accesses=target['clock_accesses'],
                name_words=target['name_words'],name_accesses_equal=len(events[6]),
                chosen_words=target['chosen_words'],chosen_accesses_equal=len(events[7]),
                chosen_bytes_equal=144,chosen_node_equal=True,
                clock_bytes_equal=200,soc_bytes_equal=64,name_bytes_equal=48,cursor_bytes_equal=8,
                published_capacity=state.platform.capacity,length_markers=fw.file.template_markers,
                handoff=report['xnu_platform_clock'],firmware_projection=names,
                txm_identity=fw.model.identity,boot_cpu_selected=False)


if __name__=='__main__':
    target=original()
    with tempfile.TemporaryDirectory() as tmp:
        report=compare(compile_session(tmp),target)
    ROOT.mkdir(parents=True,exist_ok=True)
    write(ROOT/'arm-init.json',report)
    print(json.dumps(report,indent=2),flush=True)
