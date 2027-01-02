"""New community/native-leaf composition; reuse accepted target leaf maps."""
import argparse
import gzip
import json
from pathlib import Path

import send
from community_codec import PIN
from community_session import OriginalProtocol, SoftwareMailbox, CommunitySEPSession
from community_target import TargetMailboxLeaves


def protocol_state(session):
    saved = session.snapshot()
    return {name: saved[name] for name in ('endpoints', 'names', 'messages')}


def check(artifacts, q):
    out = q / 'sep-community-target'
    assert not (out / 'checks.json').exists(), 'new composition already retained'
    # These are existing accepted inputs. Their old cases are not executed here.
    for name in ('sep-asc-v6', 'sep-ap-mailbox-receive'):
        assert json.loads((q / name / 'checks.json').read_text())['status'] == 'PASS'
    protocol = OriginalProtocol(artifacts / ('sources/m1n1-' + PIN))
    target = TargetMailboxLeaves(protocol, artifacts=artifacts, q=q,
        mapped_base=0x500000, object_address=0x410000,
        packet_address=0x420000, stack_pointer=0x727f00, return_address=0x7fff8400)
    source_peer = SoftwareMailbox(protocol, base=0x500000)
    source = CommunitySEPSession(protocol, source_peer, base=0x500000)
    rows = []
    accepted = json.loads((q / 'sep-ap-send/checks.json').read_text())
    sent = []
    for row in accepted['paths']:
        if row['request'] is None:
            continue
        path = q / 'sep-ap-send' / row['name'] / 'checkpoint.json.gz'
        with gzip.open(path, 'rt') as stream:
            saved = json.load(stream)
        stores = [s for s in saved['trace']
                  if s['op'] == 'store' and s['pc'] == 0xfffffe000951a360]
        raw, high = (s['value'] for s in stores)
        source.send_raw(raw)
        target.send_pair(raw, high)
        sent.append(dict(source_case=row['name'], word0=hex(raw), word1=hex(high)))
    assert len(sent) == 5
    assert target.peer.inbox == source_peer.inbox
    assert target.peer.trace == source_peer.trace
    rows.append(dict(name='saved-target-packets-native-inbox-vs-original-SEP',
                     status='PASS', packets=sent))

    def packet(ep, kind=3, param=0, data=0, tag=0):
        return protocol.codec.encode(dict(EP=ep, TAG=tag, TYPE=kind, PARAM=param, DATA=data))

    incoming = [
        packet(7, data=0x12345678, tag=3),
        packet(0xfd, kind=0, param=7, data=int.from_bytes(b'TEST', 'big')),
        packet(9, data=0xfedcba98),
        packet(7, data=0x89abcdef, tag=4),
        packet(0xfd, kind=1, param=8, data=int.from_bytes(b'IGNR', 'big')),
    ]
    for n, raw in enumerate(incoming):
        high = 0x1122334400000000 | n
        target.peer.supply_outbox(raw, high, origin='explicit composition incoming packet')
        source_peer.supply_outbox(raw, high, origin='explicit composition incoming packet')
    source.pump()
    read_pairs = []
    while not protocol.control_type(target.read_control()).EMPTY:
        read_pairs.append(target.receive_pair())
    assert [pair[0] for pair in read_pairs] == incoming
    assert [pair[1] for pair in read_pairs] == [0x1122334400000000 | n for n in range(5)]
    assert not target.peer.outbox
    assert target.peer.trace == source_peer.trace
    rows.append(dict(name='original-ASC-vs-native-CTRL-and-OUTBOX-ordered-ports',
                     status='PASS', pairs=len(read_pairs), all_64bit_words_preserved=True))

    delivered_peer = SoftwareMailbox(protocol, base=0)
    delivered = CommunitySEPSession(protocol, delivered_peer, base=0)
    for low, high in read_pairs:
        delivered_peer.supply_outbox(low, high, origin='target ASC leaf-produced packet')
    delivered.pump()
    assert protocol_state(delivered) == protocol_state(source)
    for ep in (7, 9, 7, 7):
        assert delivered.receive(ep) == source.receive(ep)
    assert protocol_state(delivered) == protocol_state(source)
    rows.append(dict(name='target-produced-packets-through-original-endpoint-state',
                     status='PASS', discovered_endpoint=7, discovered_name='TEST'))

    out.mkdir(exist_ok=True)
    state = dict(peer=target.peer.snapshot(), memory=send.blocks(target.state.memory),
                 trace=target.state.trace, calls=target.calls,
                 delivered=delivered.snapshot())
    (out / 'checkpoint.json').write_text(json.dumps(state, indent=2) + '\n')
    report = dict(status='PASS', checks=rows, source_pin=PIN,
        target_map_leaf_calls=len(target.calls),
        leaves=['0xfffffe000884abf8', '0xfffffe000884abdc', '0xfffffe000884b4ec'],
        original_A64_cases_reexecuted=False, hardware_operations=0,
        scope='target-word leaf maps on explicit software FIFO, independent original m1n1 protocol',
        native_provider_and_mapping_VA_produced=False,
        MMIO_FIFO_side_effects='software contract; not measured on native hardware')
    (out / 'checks.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', checks=len(rows), target_map_leaf_calls=len(target.calls),
                          ordered_port_trace_equal=True, hardware_operations=0)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--q', type=Path, required=True)
    check(**vars(parser.parse_args()))
