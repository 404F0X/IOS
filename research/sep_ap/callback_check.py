"""Only exception propagation in new SEP ctypes wrappers; zero A64 replay."""
import argparse
import json
from pathlib import Path
import send as s
import check as sender
import transport as t
import transport_check as transport


def check(q):
    artifacts=Path(__file__).resolve().parents[2].parent/'recovered-artifacts'
    abi=s.load_abi(artifacts);rows=[]
    for component,operation in [('send','read'),('send','write'),('send','service'),
                                 ('transport','read'),('transport','service')]:
        error=ValueError(component+' '+operation+' explicit callback failure')
        def fail(*args):raise error
        if component=='send':
            source=json.loads((q/'sep-ap-send/source.json').read_text())
            case=dict(name='callback-only',state=2 if operation=='write'else 4,endpoint=0xfe,debug=0)
            state,frame=sender.fixture(case,source,abi)
            library=q/'sep-ap-send/send.so'
            def run():return s.readable(state,sender.MANAGER,sender.ENDPOINT,sender.MESSAGE,sender.FLAGS,sender.SP,library=library)
        else:
            source=json.loads((q/'sep-ap-send/transport-21G93/source.json').read_text())
            case=dict(transport.CASES[0 if operation=='read'else -1],
                object=transport.OBJECT,message=transport.PACKET,provider=transport.PROVIDER,wait=1)
            state,frame=transport.fixture(case,abi,source)
            library=q/'sep-ap-send/transport-21G93/transport.so'
            def run():return t.readable(state,case,library)
        if operation=='service':state.external_provider=fail
        else:setattr(state,'load'if operation=='read'else'store',fail)
        try:run()
        except ValueError as caught:assert caught is error
        else:raise AssertionError('ctypes swallowed exception')
        if operation=='read':assert not state.trace
        if operation=='write':assert all(x['op']!='store'for x in state.trace)
        if operation=='service':assert state.trace[-1]['op']=='external_call'
        rows.append(dict(component=component,operation=operation,status='PASS'))
    output=q/'sep-ap-callbacks';output.mkdir(exist_ok=True)
    report=dict(status='PASS',paths=rows,original_instructions=0)
    (output/'checks.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--q',type=Path,required=True)
    check(**vars(parser.parse_args()))
