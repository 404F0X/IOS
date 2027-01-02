"""New original-m1n1 protocol-state integration; no prior A64/codec replay."""
import argparse
import gzip
import json
from pathlib import Path

from community_codec import PIN
from community_session import OriginalProtocol,SoftwareMailbox,CommunitySEPSession,NeedInput

K=0xfffffe0000000000


def saved_case(root,row):
    with gzip.open(root/row['name']/'checkpoint.json.gz','rt')as stream:return json.load(stream)


def check(artifact_root,q):
    protocol=OriginalProtocol(artifact_root/('sources/m1n1-'+PIN))
    backend=SoftwareMailbox(protocol,base=0)
    session=CommunitySEPSession(protocol,backend,base=0)
    checks=[]
    def passed(name,**fields):checks.append(dict(name=name,status='PASS',**fields))
    def packet(endpoint,kind=3,param=0,data=0,tag=0):
        return protocol.codec.encode(dict(EP=endpoint,TAG=tag,TYPE=kind,PARAM=param,DATA=data))

    send_root=q/'sep-ap-send'
    accepted=json.loads((send_root/'checks.json').read_text());assert accepted['status']=='PASS'
    actual_packets=[]
    for row in accepted['paths']:
        if row['request']is None:continue
        saved=saved_case(send_root,row)
        stores=[s for s in saved['trace']if s['op']=='store'and s['pc']==K+0x951a360]
        assert len(stores)==2 and stores[1]['value']==0
        raw=stores[0]['value'];before=len(backend.trace)
        session.send_raw(raw)
        assert backend.inbox[-1]==dict(word0=raw,word1=stores[1]['value'])
        assert[(r['op'],r['register'],r['value'])for r in backend.trace[before:]]==[
            ('write','INBOX0',raw),('write','INBOX1',0)]
        actual_packets.append(dict(case=row['name'],word0=hex(raw),word1=0,
            source=str(send_root/row['name']/'checkpoint.json.gz'),producer_pc=hex(K+0x951a360)))
    assert len(actual_packets)==5
    passed('target-produced-packets-through-original-send',packets=actual_packets)

    one,two,other=packet(7,data=1,tag=8),packet(7,data=2,tag=9),packet(9,data=3)
    discovery=packet(0xfd,kind=0,param=7,data=int.from_bytes(b'TEST','big'))
    ignored_discovery=packet(0xfd,kind=1,param=8,data=int.from_bytes(b'IGNR','big'))
    for raw in [one,discovery,other,ignored_discovery,two]:
        backend.supply_outbox(raw,0,origin='explicit software incoming message ABI')
    before=len(backend.trace);session.pump()
    operations=[r['register']for r in backend.trace[before:]]
    assert operations==['OUTBOX_CTRL','OUTBOX0','OUTBOX1']*5+['OUTBOX_CTRL']
    assert session._sep.epnum2name=={7:'TEST'}and session._sep.epname2num=={'TEST':7}
    assert not session._sep.msgs[0xfd]and len(session._sep.msgs[7])==2
    passed('original-drain-fifo-and-discovery',register_operations=len(operations),endpoints={7:'TEST'},
           nonzero_discovery_TYPE_consumed_without_registration=True)
    assert session.receive(7)==one and session.receive(9)==other and session.receive(7)==two
    assert session.receive(7)is None
    passed('original-per-endpoint-fifo-and-empty-return')

    receive_root=q/'sep-ap-receive'
    accepted=json.loads((receive_root/'checks.json').read_text());assert accepted['status']=='PASS'
    queue_packets=[]
    for row in accepted['paths']:
        if row['name']not in('queue-push','queue-wrap'):continue
        saved=saved_case(receive_root,row)
        stores=[s for s in saved['trace']if s['op']=='store'and s['pc']==K+0x95181ac]
        assert len(stores)==1
        raw=stores[0]['value'];fields=protocol.codec.decode(raw)
        backend.supply_outbox(raw,0,origin='saved target AP queue store: '+row['name'])
        assert session.receive(fields['EP'])==raw
        queue_packets.append(dict(case=row['name'],value=hex(raw),producer_pc=hex(K+0x95181ac)))
    passed('saved-target-queue-packets-through-original-receive',packets=queue_packets)

    before=session.snapshot();restored=CommunitySEPSession.restore(protocol,json.loads(json.dumps(before)))
    assert restored.snapshot()==before
    backend.supply_outbox(one,0,origin='independence check')
    assert not restored.backend.outbox and len(backend.outbox)==1
    assert session.receive(7)==one
    passed('exact-protocol-state-restore-and-independent-sessions')

    limited_backend=SoftwareMailbox(protocol,base=0)
    limited=CommunitySEPSession(protocol,limited_backend,base=0,operation_budget=2)
    limited_backend.supply_outbox(one,0,origin='partial original drain ABI')
    try:limited.pump()
    except NeedInput as exc:
        assert exc.detail==dict(kind='register_operation_budget',operation='read',address=0x8838,width_bits=64)
    else:raise AssertionError('missing operation-budget boundary')
    partial=limited.snapshot();assert partial['mailbox']['outbox0_read']and len(partial['mailbox']['outbox'])==1
    continued=CommunitySEPSession.restore(protocol,json.loads(json.dumps(partial)))
    assert continued.snapshot()==partial
    continued.operation_budget=16
    assert continued.receive(7)==one and continued.receive(7)is None
    passed('partial-register-pair-saved-before-pop-and-continued-on-new-call',
        next_operation='OUTBOX1 read',no_duplicate_message=True)

    try:backend.read(0x44,width=32)
    except NeedInput as exc:assert exc.detail['kind']=='ASC_register_value'
    else:raise AssertionError('unknown CPU_CONTROL was guessed')
    try:backend.read(0x8800,width=32)
    except NeedInput as exc:assert exc.detail['kind']=='ASC_register_access'
    else:raise AssertionError('wrong register width accepted')
    passed('unsupported-register-values-and-widths-stop')

    rename=packet(0xfd,kind=0,param=7,data=int.from_bytes(b'NEW!','big'))
    wide=packet(0xfd,kind=0,param=0x80,data=int.from_bytes(b'WIDE','big'))
    for raw in [rename,wide]:backend.supply_outbox(raw,0,origin='original discovery edge ABI')
    session.pump()
    assert session._sep.epnum2name[7]=='NEW!'and session._sep.epname2num['TEST']==7
    assert session._sep.epnum2name[0x80]=='WIDE'
    passed('original-discovery-retains-old-name-alias-and-8bit-number',
        target_32_entry_registry_rule_applied=False)

    output=q/'sep-community-session';output.mkdir(exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(session.snapshot(),indent=2)+'\n')
    (output/'partial-checkpoint.json').write_text(json.dumps(partial,indent=2)+'\n')
    report=dict(status='PASS',source_pin=PIN,original_classes=['SEP','SEPMessage','ASCRegs','Register64'],
        checks=checks,register_layout=protocol.registers,
        scope='original SEP protocol methods over explicit software ASC FIFO contract',
        native_T8132_ASCWrapV6_MMIO_bound=False,native_provider_constructed=False,
        target_instructions_executed=0,hardware_operations=0,
        source=str(artifact_root/('sources/m1n1-'+PIN)),
        old_codec_or_A64_cases_rerun=False)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',checks=len(checks),target_packets=len(actual_packets),
        target_queue_packets=len(queue_packets),source_pin=PIN,target_instructions=0,hardware_operations=0)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',type=Path,required=True);parser.add_argument('--q',type=Path,required=True)
    check(**vars(parser.parse_args()))
