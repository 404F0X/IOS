"""Check that a missing TXM-only header preserves sibling startup consumers."""
import tempfile

from cold_check import load,write,handoff
from monitor_session import (open_input,Return,CurrentFields,BootRecipient,Account,
                             VM,compile_session,execute,summary)


def main():
    case,_,_,domain,_=open_input('handoff')
    try:
        row=next(r for r in case['plan']['rows'] if r['name']=='TXM-ro')
        # Withhold one byte of the existing TXM Mach-O header through the
        # source callback. The retained image, saved input and RAM are intact.
        missing=row['base']
    finally:
        domain.main_reader.close()
    tail,fields,ap,account=Return(),CurrentFields(),BootRecipient(),Account()
    vm=VM.software_abi()
    with tempfile.TemporaryDirectory() as tmp:
        state,_,_,_=execute(compile_session(tmp),'handoff',tail=tail,current_fields=fields,
                            ap=ap,vm=vm,account=account,capture_state=True,
                            omit_range=(missing,1))
    assert state.failed==4,('failed components',state.failed)
    expected=1|2|4|8|16|256|512|8192|65536|131072
    assert state.attempted==expected,('attempted components',state.attempted)
    assert state.origin.status==0 and state.origin.known==511
    assert state.txm.stage==2 and state.txm.missing==missing
    assert state.kernel.published and state.kernel.output_bytes==125
    assert ap.status==0 and all(ap.boot_written) and all(ap.args_written)
    assert state.tree.consumed==18832 and state.cpu.cpu_id==state.cpu.slot==0
    assert state.field_result.completed==10 and state.field_result.fields_read==50
    assert state.field_result.evidence_used==3
    assert state.inventory.completed==10 and state.inventory.status==0
    assert (vm.primary.status,vm.primary.dependency,vm.primary.width)==(1,1,8)
    assert not state.command.stage and not state.globals.writes
    out=handoff.LIVE/'monitor-state'
    out.mkdir(exist_ok=True)
    write(out/'txm-header-gap-with-cpus.json',dict(status='PASS_MONITOR_STATE_INDEPENDENCE',
          session=summary('handoff',state,tail,ap=ap,current_fields=fields,vm=vm,account=account),
          withheld_bytes=1,txm_input_stopped=True,sibling_consumers_completed=True,
          scope='One ordinary source read is unavailable. Firmware and snapshots are unchanged.'))
    print('PASS_MONITOR_STATE_INDEPENDENCE',state.failed,state.tree.consumed,
          state.field_result.fields_read,flush=True)


if __name__=='__main__':
    main()
