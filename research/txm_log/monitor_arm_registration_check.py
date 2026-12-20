"""Match the first registration input in a continuous projected arm_init."""
import tempfile
from cold_check import write
from monitor_session import (Account,BootRecipient,CurrentFields,Firmware,Return,VM,arm_timer,
                             arm_matrix,compile_session,execute,summary,cold_seed)
import monitor_registration_target as target


def run():
    inputs=arm_matrix.Input.profile('15')
    ref=target.original(inputs)
    print('ORIGINAL_TOPOLOGY',ref['prefix'],ref['setup'],ref['parse'],flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        ap,fw,tail=BootRecipient(),Firmware(),Return()
        fields,vm,account=CurrentFields(),VM.software_abi(),Account()
        state,*_=execute(fn,'handoff',tail=tail,ap=ap,firmware=fw,current_fields=fields,
                         vm=vm,account=account,capture_state=True,cpu_seed=cold_seed(),project_rows=True,
                         timer=arm_timer.Input.profile('software'),matrix=inputs)
        r=state.registration
        assert not state.failed and state.attempted&268435456,(hex(state.failed),r.status,hex(r.stop),r.width)
        assert state.matrix.completed and not r.status and r.first.registration_pending
        assert r.sp==ref['sp'] and r.stop==ref['stop'] and r.boot==state.platform.boot
        assert bytes(ap.boot)==ref['boot'] and r.tree_bytes==ref['tree_size']==state.template_identity.tree_size
        assert state.platform.tree==ref['root'] and r.cpus==ref['cpus']
        assert r.first.physical==ref['physical'] and not r.first.boot_cpu_selected
        for key,current in (('output',bytes(r.first.output)),('offsets',bytes(r.offsets))):
            diff=[i for i,(x,y) in enumerate(zip(current,ref[key],strict=True)) if x!=y]
            assert not diff,(key,len(diff),diff[:24])
        assert r.kernel_shift==ref['shift']==14 and r.user32_shift==ref['user32']==14
        assert r.first.arguments.limit==ref['limit'] and r.cursor.mask==ref['remaining_mask']
        assert r.cursor.visited==ref['visited']==1 and r.cursor.mask==r.first.arguments.mask>>1
        assert tuple(r.cursor.physical_to_logical)==ref['mapping']
        assert tuple(r.cursor.maximum_aff0)==ref['max_aff0']
        assert r.defaults_checked==3 and r.pointer_reads==5
        pointer=lambda pc:(target.BASE+pc,'r',target.timer.BOOT_POINTER,8,r.boot)
        expected=[pointer(0x814f8e4),pointer(0x814f91c),
                  (target.BASE+0x814f948,'w',target.SHIFT,4,r.kernel_shift),
                  (target.BASE+0x814f950,'w',target.USER32,4,r.user32_shift),
                  pointer(0x814f954),pointer(0x815b7bc),pointer(0x815b7e0)]
        assert ref['fields']==expected
        # The two DT inputs need independent node lookups even when they
        # produce the same first CPU bytes.
        assert state.platform.serialized!=r.tree_bytes and state.runtime_identity.timing.required_property==1
        assert not state.first_cpu.status and state.first_cpu.registration_pending
        # The two paths agree on the complete CPU topology payload. The
        # adjacent WFE variable has a different producer in the live path.
        live,cold=bytes(r.first.output),bytes(state.first_cpu.output)
        at=target.timer.EVENTI-target.ROWS
        assert at==1432 and live[:at]==cold[:at] and live[at+4:]==cold[at+4:]
        assert cold[at:at+4]==b'\xff'*4 and live[at:at+4]==state.timer.eventi.to_bytes(4,'little')
        assert state.cpu_rows.cursor.visited==10 and not state.cpu_rows.status
        view=summary('handoff',state,tail,fw,ap,fields,vm,account)['xnu_firmware_registration']
    return dict(status='PASS_AP_FIRST_REGISTRATION_INPUT',native_boot=False,
                source='J717AP projection, software timer, AMXIDR 0xf, cold topology pointer fixups',
                continuous_original_words=ref['words'],pre_setup_words=ref['prefix'],
                setup_words=ref['setup'],parse_words=ref['parse'],selected_field_accesses_equal=len(expected),
                captured_window_bytes_equal=1456,topology_bytes_equal=1432,adjacent_wfe_bytes_equal=4,
                configuration_byte_equal=True,offset_bytes_equal=16,iterator_state_equal=True,
                stack_pointer_equal=True,registration_argument_equal=True,original_row_equal=True,
                registration=view)


if __name__=='__main__':
    report=run()
    target.OUT.mkdir(parents=True,exist_ok=True)
    write(target.OUT/'compact.json',report)
    print(report['status'],report['continuous_original_words'],report['registration'],flush=True)
