"""Only new optional-region host ABIs; reuse the saved-prefix comparator."""
from __future__ import annotations
import argparse
from pathlib import Path
import mmu_runtime_channel_handshake_host_check as host

def cases():
    return [dict(name='optional-clear65',no_destination=True,count=0,capacity=0,clear_length=65),
        dict(name='optional-missing-clear8',no_destination=True,count=0,capacity=0,clear_length=8,missing_clear=True)]

original_input=host.finite_input
original_words=host.original
def original(code,data):
    # Unicorn transport mapping only. LeafBus still rejects every missing
    # byte; this page supplies no backing or successful target access.
    return original_words(code,data,(host.HOST+0x1000,))

def finite_input(case,primary):
    data=original_input(case,primary);memory=host.unpack(data['ram'])
    def put(address,value,width=8):memory.update(enumerate(value.to_bytes(width,'little'),address))
    put(host.HOST+0x38,host.PHYS+0x1000);put(host.HOST+0x40,case['clear_length'])
    if not case.get('missing_clear'):memory.update((host.HOST+0x1000+j,0xa5)for j in range(0x100))
    data.update(ram=host.pack(memory),feature='new optional region through real cached mapper and935B4 memset',
        main_Bus_continued=False,old_ABIs=0)
    return data

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=Path('../../ane-channel-optional-memory'))
    parser.add_argument('--payload',type=Path,default=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'))
    parser.add_argument('--cached-reference',action='store_true')
    parser.add_argument('--finish-saved-new',action='store_true')
    args=parser.parse_args()
    host.definitions=cases;host.finite_input=finite_input;host.original=original
    host.WINDOWS+=((0x93544,0x936d0),)
    result=host.check(args)
    result['feature']='actual optional-region map and memset; two new finite function ABIs'
    host.save(args.output/'checks.json',result)
