"""Bounded AP-side notification producer evidence in the actual T8132 kernelcache."""
import argparse
import json
from pathlib import Path
import sys

import capstone

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'avd'))
from locate import macho,map_va


def discover(kernel,output):
    raw=kernel.read_bytes()
    components={}
    for e in macho(raw)['entries']:
        if e['id'] in ('com.apple.driver.AppleH16ANEInterface','com.apple.driver.AppleT8132ANEHAL','com.apple.driver.RTBuddy'):
            components[e['id']]=dict(file_offset=hex(e['file_offset']),image=macho(raw,e['file_offset']))
    im=components['com.apple.driver.AppleH16ANEInterface']['image']
    cs=capstone.Cs(capstone.CS_ARCH_ARM64,0)
    def window(start,end):
        off=map_va(im,start,end-start)
        data=raw[off:off+end-start]
        ins=list(cs.disasm(data,start))
        assert len(ins)*4==len(data)
        return dict(entry=hex(start),end=hex(end),file_offset=hex(off),raw=data.hex(),
            words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins])
    result=dict(kernel_identity='Existing target: xnu-10063.142.1~1 RELEASE_ARM64_T8132; top UUID db1cf903-19a2-4b68-6ce7-ce4e1131bfa1',
        components=components,init_endpoint_function=window(0xfffffe0008f05998,0xfffffe0008f05c04),
        selector_region=window(0xfffffe0008f05a40,0xfffffe0008f05b84),
        set2_sender=window(0xfffffe0008f05f84,0xfffffe0008f06024),
        scalar_value_source=window(0xfffffe0008f059f4,0xfffffe0008f05a00),
        value_store=window(0xfffffe0008f05bac,0xfffffe0008f05bbc),
        endpoint_table_export=window(0xfffffe0008f04bd4,0xfffffe0008f04c2c),
        selector_fields=dict(driver='uint64[H11ANEIn+0x220]',hardware_type='uint32[driver+0xe118]',
            sub_type='uint32[driver+0x15c], on selected hardware-type branches',
            output='uint64[H11ANEIn+endpoint*0x48+0x1b8]',
            value_output='uint64[H11ANEIn+endpoint*0x48+0x1c0], target literal 1'),
        exact_observation='Hardware type0xe0 with sub_type0x200 selects 0x401660000 at8f05abc/8f05b78, then STR8f05b80. This runtime selector input is not bound to T8132 hardware in this result.',
        set2=dict(opcode='0x2a (CSNE_CMD_IPC_ENDPOINT_SET2 log anchor)',
            sender_call='0xfffffe0008f06014 ->0xfffffe0008f021d4',command_bytes='0x30',
            body='H11ANEIn+endpoint*0xa0+0xb8'),
        exported_descriptor=dict(source='H11ANEIn+endpoint*0x48+0x190',size='0x48',
            notify_address_offset='0x28',notify_value_offset='0x30',
            copy_call='0xfffffe0008f04c28 ->0xfffffe0007fc0a50',
            note='Actual external endpoint table export. Conversion to legacy inline firmware setup command remains unresolved.'),
        gap='The established firmware setup17a9c is dispatch index2 with fields through+0x44. AP SET2 uses opcode0x2a and 0x30 bytes. No equivalence or conversion to the old setup layout is asserted.',
        device_identity='Static physical-address selection is visible; runtime hardware_type/sub_type and the endpoint-table/SET2 conversion remain unresolved. Fixture address0x40000000 is unused.')
    strings=[]
    for address in (0xfffffe0007321fd1,0xfffffe0007317c1f,0xfffffe0007321f1d):
        off=map_va(im,address)
        strings.append(dict(address=hex(address),text=raw[off:off+170].split(b'\0')[0].decode()))
    result['strings']=strings
    output.mkdir(parents=True,exist_ok=True)
    (output/'discovery.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(selector_words=81,source='AppleH16ANEInterface IPC_initEndPoint',
        ap_opcode='0x2a',firmware_legacy_dispatch=2,conversion='unresolved')))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    discover(a.kernel,a.output)
