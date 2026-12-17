"""TXM caller observations from the current SPTM publication, with no file reads."""
import tempfile

from cold_check import load,write,handoff
from boot_account_target import OUT as GUEST,SOURCES
from monitor_session import (Return,CurrentFields,BootRecipient,VM,Firmware,Account,
                             compile_session,execute,summary)
from monitor_session_check import compare_startup


def compare(fn,name):
    calls=[]
    def observe(_,p,a,b,c,account):
        calls.append(([p,a,b,c],account))
    tail,fields,ap,account=Return(),CurrentFields(),BootRecipient(),Account()
    vm=VM.software_abi(compare_tail=name=='handoff')
    firmware=Firmware() if name=='handoff' else None
    state,_,_,requests=execute(fn,name,tail=tail,current_fields=fields,ap=ap,vm=vm,
                               firmware=firmware,account=account,observe_account=observe)
    row=summary(name,state,tail,firmware,ap,fields,vm,account)
    print(name,state.failed,row['txm'].get('caller_accounting'),row['txm'].get('range_source'),flush=True)
    assert state.attempted==(8191 if firmware else 8191-1024-64) and not state.failed
    assert not requests and state.txm.cold.stop==0x20894 and state.txm.cold.page_count==4
    assert state.startup.metadata.lookup.stop==0x1cf9c
    assert state.cpu.record==fields.record and state.kernel.published
    assert (vm.primary.dependency,vm.primary.width)==(1,8)
    if firmware: assert vm.software.vm.reached_layout and firmware.model.identity==2
    else: assert not vm.software.writes
    guest=load(GUEST/(name+'.json'))
    assert [args for args,count in calls]==[item[1:] for item in guest['calls']]
    timeline=[count for args,count in calls]+[account.extent.accounted]
    assert timeline==[guest['account_before']]+[item[2] for item in guest['events']]
    assert account.row_reads==len(guest['row_reads'])
    assert account.initial==guest['account_before'] and account.extent.accounted==guest['account_after']
    assert hex(account.stop)==guest['stop']
    assert [account.extent.base,account.extent.capacity,account.extent.length]==guest['descriptor']
    span=state.range
    assert span.name==b'TrustCache' and span.catalog_count==span.examined==state.txm.inventory.count
    assert span.exact_matches==span.name_matches==span.covering_matches==span.region_matches==1
    assert span.range_va==account.extent.base and span.range_va_end==span.range_va+account.extent.length
    assert span.rounded_end==span.image_end and span.region_count==state.publication.regions
    assert account.extent.requests==span.pages==len(calls)
    assert row['txm']['range_source']['same_extent']
    return dict(session=row,metadata=compare_startup(state,name),counter_values=timeline,
                caller_instructions=guest['extra_instructions'],descriptor_bytes_compared=24,
                all_request_arguments_equal=True,region_read_count_equal=True)


if __name__=='__main__':
    out=handoff.LIVE/'monitor-account-session'
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        fn=compile_session(tmp)
        for name in SOURCES:
            dest=out/(name+'.json')
            if not dest.exists():
                write(dest,dict(status='PASS_MONITOR_ACCOUNT_SESSION',**compare(fn,name),
                    scope='Independent request-only caller projection. No service results, file data or hardware input.'))
    print('PASS_MONITOR_ACCOUNT_SESSION')
