"""One physical SPTM publication, two explicitly separated VM input extents."""
import struct
import tempfile

from cold_check import load,write,handoff
from monitor_session import (Return,CurrentFields,BootRecipient,Firmware,VM,compile_session,
                             execute,summary,AP_BASE,BOOT_COPY,LAYOUT)
from monitor_boot_layout import vm_prefix_inputs
from monitor_session_check import compare_startup
from monitor_copy_source import load_copy_source


def compare(state,ap,vm):
    primary,extended=vm.primary,vm.software
    oracle=load(handoff.LIVE/'monitor-ap-input/checks.json')['ap']
    assert (primary.status,primary.dependency,primary.vm.stop)==(1,1,AP_BASE+0x814ff3c)
    assert (primary.width,primary.missing)==(8,BOOT_COPY+0x478)
    assert primary.boot_reads==3 and not primary.monitor_reads and not primary.config_reads
    narrow=vm_prefix_inputs(bytes(ap.boot),known_ranges=[(0,736)],memory_cap=vm.registers[0])
    assert narrow['first_missing_vm_field']['offset']==primary.missing-BOOT_COPY
    assert not primary.vm.reached_layout and not primary.allow_software_tail
    assert extended.status==extended.dependency==0 and extended.allow_software_tail
    assert extended.vm.stop==LAYOUT==int(oracle['layout_stop'],16) and extended.vm.reached_layout
    assert extended.vm.value==oracle['root_lookup'] and bool(extended.vm.root_va)==oracle['root_region_mapped']
    assert extended.vm.root_pa==int.from_bytes(ap.args[0x108:0x110],'little')
    assert extended.vm.avail_start==int.from_bytes(ap.args[0x18:0x20],'little')
    source=load_copy_source('target')
    assert bytes(ap.boot)==source.data[:0x480]
    expected=vm_prefix_inputs(source.data,memory_cap=vm.registers[0])
    assert extended.vm.mem_size==expected['effective_software_mem_size']==oracle['software_memory_size']
    assert extended.config_reads==3 and extended.monitor_reads>0
    rows=[pa+extended.vm.root_va-va for pa,va,n in source.regions
          if va and va<=extended.vm.root_va<va+n*0x4000]
    assert rows==[extended.vm.root_pa]
    for key in ('globals','stack'):
        data,mask=getattr(primary,key),getattr(primary,key+'_written')
        other,other_mask=getattr(extended,key),getattr(extended,key+'_written')
        assert all(other_mask[i] and data[i]==other[i] for i,present in enumerate(mask) if present)
    values=struct.unpack('<17Q',bytes(extended.globals))
    assert all(extended.globals_written)
    assert values[0:3]==tuple(expected['fields'][key]['value'] for key in ('virtBase','physBase','memSize'))
    assert values[5:7]==(expected['selected_software_mem_actual'],expected['effective_software_max_mem_actual'])
    assert values[11:13]==(extended.vm.root_pa,extended.vm.root_va)
    assert values[13]==extended.vm.avail_end==values[1]+extended.vm.mem_size
    assert all(state.kernel_config[i]==state.txm.cold.config[i] for i,m in enumerate(state.kernel_written) if m)
    return dict(common_bytes=primary.written_bytes,software_bytes=extended.written_bytes,
                global_words=len(values),root_lookup_matches_saved_region=True,initial_ranges_match=True)


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        tail,ap,fields,firmware=Return(),BootRecipient(),CurrentFields(),Firmware()
        vm=VM.software_abi(compare_tail=True)
        state,_,_,requests=execute(compile_session(tmp),'handoff',tail=tail,ap=ap,
                                   current_fields=fields,firmware=firmware,vm=vm)
        row=summary('handoff',state,tail,firmware,ap,fields,vm)
        print(row.get('vm'),flush=True)
        assert state.attempted==2047 and not state.failed and not requests,(state.attempted,state.failed)
        assert fields.record==state.cpu.record and state.cpu.cpu_id==0
        row['startup_reference']=compare_startup(state,'handoff')
        reference=compare(state,ap,vm)
    out=handoff.LIVE/'monitor-vm-session'
    out.mkdir(exist_ok=True)
    write(out/'compact.json',dict(status='PASS_MONITOR_VM_SESSION',session=row,comparison=reference,
          scope='Public bytes stop at memSizeActual. Only an explicit software comparison reaches LAYOUT.'))
    print('PASS_MONITOR_VM_SESSION',reference)
