"""Consume one saved SPTM Args constructor directly, without rerunning its publisher."""
from pathlib import Path
import struct
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'txm_log'))
import monitor_log_handoff_check as handoff
from monitor_image_catalog_check import load
from monitor_tree_check import tree_input
from sptm_bootargs_source import schema

ROOT=handoff.Q/'sptm-boot-args-state/new-source-abi'


def images(ram,base):
    """Use names from the producing snapshot, with no assumed row order."""
    count=struct.unpack('<I',ram.read(base+0xa5410,4))[0]
    assert 0<count<=40
    result={}
    for index in range(count):
        raw=ram.read(base+0xa5418+40*index,40)
        address=struct.unpack_from('<Q',raw)[0]
        name=ram.read(address,40).split(b'\0',1)[0].decode('ascii')
        assert name and name not in result
        result[name]=struct.unpack_from('<QQI',raw,16)
    return result


class ConstructorPhase(handoff.Phase):
    """All addresses initially come from this actor's own translated accesses."""

    def __init__(self,case,actor,reader,*,root=ROOT,final=None):
        assert actor in ('target','C')
        saved=load(root/('target.json.gz' if actor=='target' else 'C-v1/C.json.gz'))
        assert not saved['actual_main'] and not saved['constructor_caller_connected']
        base=case['barrier_image_base']
        self.monitor_base=base
        self.args_va=base+0xa5018
        assert saved.get('stop',saved.get('result',{}).get('stop'))==base+0x760f0
        self.reader=reader
        # A later exit carries all overlays, including the post-constructor
        # fields. Keep the original access log to identify their producers.
        for item in (saved if final is None else final)['overlays']:
            reader.write(item['address'],bytes.fromhex(item['data']))

        def physical(va,mode):
            p,={r['PA'] for r in saved['translated_accesses'] if r['VA']==va and r['mode']==mode}
            return p

        self.args=reader.read(physical(base+0xa5018,'w'),0x188)
        self.shared=self.args[0xd0:0x160]
        version,count_at,rows_at=struct.unpack_from('<I4xQQ',self.shared)
        assert version==3
        count=struct.unpack('<I',reader.read(physical(count_at,'r'),4))[0]
        first=physical(rows_at,'r')
        self.rows=[struct.unpack('<QQI',reader.read(first+24*i,20)) for i in range(count)]
        assert self.pa(rows_at,24*count)==first and self.read(base+0xa5018,0x188)==self.args
        self.header=struct.unpack_from('<Q',self.args,0x60)[0]
        assert self.read(self.header,4)==b'DEBG'
        self.pool=self.read(base+0x59200,8)
        first_page,self.used=struct.unpack('<II',self.pool)
        top=struct.unpack_from('<Q',self.args,0x18)[0]
        assert top==case['source_top_constraint']==case['fields']['phys_base']+first_page*0x4000
        self.images=images(self,base)
        self.boot_pa,self.boot_va,pages=self.images['BootArgs']
        assert pages==1 and self.pa(self.boot_va,736)==self.boot_pa
        assert self.boot_pa+pages*0x4000==top
        self.boot=self.read(self.boot_va,736)
        carrier=schema(2).parse(self.boot)
        assert carrier.revision==2 and carrier.top_of_kernel_data==top
        self.tree,self.length=carrier.devtree,carrier.devtree_size
        self.command_bytes=len(carrier.cmdline.encode('ascii'))
        self.tree_pa=self.pa(self.tree,self.length)
        assert self.images['DeviceTree']==(self.tree_pa,self.tree,self.length//0x4000)
        assert self.images['TXM-ro'][1]==struct.unpack('<Q',self.read(self.header+32,8))[0]
        assert self.tree==struct.unpack_from('<Q',self.args,8)[0]
        self.serialized=tree_input(self)
        self.io_rows=struct.unpack_from('<I',self.args,0x140)[0]
        # Admit only the descriptor bytes assigned by this actual constructor.
        stores=[(a-base-0xa5018,n,bytes.fromhex(raw)) for op,_,a,n,raw in saved['accesses']
                if op=='w' and base+0xa5018<=a<base+0xa51a0]
        written=set()
        for pos,n,value in stores:
            assert self.args[pos:pos+n]==value
            written.update(range(pos,pos+n))
        for lo,hi in ((8,16),(0x18,0x20),(0x60,0x68),(0xd0,0xd4),(0xd8,0x12c),
                      (0x130,0x144),(0x148,0x15c)):
            assert set(range(lo,hi))<=written,(hex(lo),hex(hi))
        self.written=len(written&set(range(0xd0,0x160)))
        self.summary=dict(source=str(root),region_rows=count,io_rows=self.io_rows,image_rows=len(self.images),
                          shared_bytes=len(self.shared),written_shared_bytes=self.written,
                          dt_bytes=len(self.serialized),dt_capacity=self.length,
                          carrier_revision=int(carrier.revision),command_bytes=self.command_bytes,
                          used_pages=self.used,actual_main=False,previous_words_replayed=0)
