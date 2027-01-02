"""One SPTM publication, two diagnostic views and a separate TXM guest."""
from contextlib import closing
import ctypes as C
import struct
import tempfile

import cold_check as cold
from cold_check import log,handoff,load,write,LoaderBacking,arm
from monitor_session import Return,Firmware,BootRecipient,compile_session,execute,summary
from arm_vm_handoff_check import SPTM_COPY,BOOT_COPY
from monitor_ap_input_check import ROOT,exits,COPIED
from model_check import projected_file
from monitor_tree_check import hash_bytes
from monitor_session_check import compare_startup


def compare(state,arena,firmware,ap,*,observe_diagnostic=None):
    case=load(ROOT/'exit/input.json.gz')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    template,markers=projected_file(case)
    assert len(template)==firmware.file.consumed and markers==firmware.file.template_markers
    assert firmware.file.model==b'iPad16,3' and firmware.model.identity==2
    assert firmware.model.found and not state.txm.model.found and state.txm.model.identity==1
    assert state.layout.source!=firmware.layout.source and firmware.layout.count==64
    assert state.layout.table_link==firmware.layout.table_link
    assert state.layout.related_link==firmware.layout.related_link
    peer=firmware.diagnostic
    assert firmware.initial_messages==2 and peer.state.completed==peer.state.tickets==3
    runtime=state.startup.runtime
    assert firmware.highest_exclusive==1008 and state.txm.cold.log.completed==2
    assert runtime.state.completed==runtime.state.tickets==4
    assert bytes(runtime.buffer[:256])==arena[:256]
    assert bytes(runtime.buffer[512:])==arena[512:log.N]
    assert arena[:256]==bytes(peer.buffer[:256]) and arena[512:log.N]==bytes(peer.buffer[512:])
    assert arena[log.N:]==bytes(0x8000)+b'\xa5'*0x4000
    with tempfile.TemporaryDirectory() as tmp,closing(LoaderBacking(case['plan'])) as ref:
        entry=cold.build(tmp)
        ram=exits(case,'target',ref)
        # The exit is an independent oracle. The C entry received only the
        # pre-constructor state and its explicitly saved software counter.
        assert ap.status==0 and ap.copy.boot==ram.x1
        assert state.publication.address==ap.copy.args==ram.x2
        assert all(ap.boot_written) and all(ap.args_written) and all(ap.globals_written)
        assert bytes(ap.boot)==ram.ap_boot and bytes(ap.args)==ram.args
        assert bytes(ap.boot)[:736]==ram.boot and ap.copy.reads==200
        assert struct.unpack('<QQQQ',bytes(ap.globals))==(BOOT_COPY,SPTM_COPY,
            struct.unpack_from('<Q',ram.args,0xc8)[0],struct.unpack_from('<Q',ram.args,0x18)[0])
        assert state.kernel.source==SPTM_COPY+0xd0 and state.kernel.published
        # The version discriminator is read once, but the destination
        # contains a newly written ready byte in its place.
        assert state.kernel.bytes==len(COPIED)+4 and not state.kernel.regions
        assert state.kernel.output_bytes==len(COPIED)+1
        assert all(ap.args[0xd0+i]==state.kernel_config[i] for i in COPIED)
        assert state.tree.byte_hash==hash_bytes(ram.serialized)
        assert state.tree.consumed==len(ram.serialized)==state.cpu.tree_bytes
        assert state.cpu.cpu_id==state.cpu.slot==0
        assert all(state.kernel_config[i]==state.txm.cold.config[i] for i in COPIED|{0})
        def item(u,boot):
            # Match the session's empty software list and zero extra input.
            struct.pack_into('<Q',boot,0x40,0)
            struct.pack_into('<QQ',boot,0x58,ram.boot_va+108,0)
            assert bytes(boot)==bytes(state.txm.input)
        def guest(u,image,baseline,data,tree,*_):
            assert peer.image==runtime.image==image and baseline.log.completed==firmware.initial_messages
            assert bytes(state.txm.cold)==bytes(baseline)
            assert bytes(data)==arena==bytes(u.mem_read(baseline.log.base,len(data)))
            boot_config=bytes(baseline.config)
            assert boot_config==bytes(state.txm.cold.config)
            assert bytes(u.mem_read(image+0x12500,len(boot_config)))==boot_config
            def branch(diagnostic,identity,layout):
                u.reg_write(arm.UC_ARM64_REG_X20,image+0x10428)
                sp=u.reg_read(arm.UC_ARM64_REG_SP)
                # Optional observation of this ordinary diagnostic branch.
                # The returned closure removes hooks and compares new data.
                finish=(observe_diagnostic(u,image,baseline,diagnostic,identity,layout)
                        if observe_diagnostic else None)
                u.emu_start(image+0x1b23c,image+0x1b324,count=50000)
                if finish: finish()
                assert u.reg_read(arm.UC_ARM64_REG_PC)==image+layout.stop
                assert u.reg_read(arm.UC_ARM64_REG_SP)==sp
                assert bytes(u.mem_read(baseline.log.base,len(data)))==bytes(diagnostic.buffer)+arena[log.N:]
                for name,(off,typ) in log.FIELDS.items():
                    assert int.from_bytes(u.mem_read(image+off,C.sizeof(typ)),'little')==getattr(diagnostic.state,name)
                at=image+0x10428
                assert u.mem_read(at+5,1)[0]==identity
                assert bytes(u.mem_read(at+0x128,64))==bytes(layout.bytes)
                for off,v in ((0x168,layout.table_link),(0x178,layout.related_link)):
                    assert int.from_bytes(u.mem_read(at+off,8),'little')==v
            # One cold guest, two independent diagnostic calls. Restore the
            # guest's private state before changing just the template view.
            context=u.context_save()
            memory=[(a,bytes(u.mem_read(a,b-a+1))) for a,b,_ in u.mem_regions()]
            branch(runtime,state.txm.model.identity,state.layout)
            u.context_restore(context)
            for a,original in memory: u.mem_write(a,original)
            page_ceil=lambda n:(n+cold.PAGE-1)&-cold.PAGE
            old,new=map(page_ceil,(len(tree),len(template)))
            if new>old: u.mem_map(ram.tree+old,new-old)
            u.mem_write(ram.tree,template)
            branch(peer,firmware.model.identity,firmware.layout)
            return dict(compared_storage=len(data),table_copy=firmware.layout.count,
                        state_bytes=C.sizeof(baseline),runtime_and_template_equal_to_guest=True,
                        diagnostic_tree_reads=firmware.tree_reads,template_unchanged=True)
        row,_=cold.run(entry,case,ram,raw,parsed,entries=2049,used_pages=ram.used,
                       shared=ram.shared,tree_bytes=ram.serialized,input_provider=item,
                       consumer=guest,page_calls=[])
        return dict(**row['consumer'],startup_instructions=row['retired'])


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        tail,firmware,ap=Return(),Firmware(),BootRecipient()
        state,space,actions,requests=execute(compile_session(tmp),'handoff',tail=tail,firmware=firmware,ap=ap)
        row=summary('handoff',state,tail,firmware,ap)
        print(row,flush=True)
        assert state.attempted==511 and not state.failed and not requests and actions==85
        row['startup_reference']=compare_startup(state,'handoff')
        assert tail.result.returned and not firmware.status
        compared=compare(state,space,firmware,ap)
    out=handoff.LIVE/'monitor-log-branches'
    out.mkdir(exist_ok=True)
    write(out/'handoff.json',dict(status='PASS_MONITOR_LOG_BRANCHES',session=row,guest=compared,
          scope='Normal TXM metadata precedes both diagnostics. XNU consumes its private AP copy. '
                'The 416 bytes copied beyond the r2 object are explicit software inputs.'))
    print('PASS_MONITOR_LOG_BRANCHES',compared)
