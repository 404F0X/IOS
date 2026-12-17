"""Replay TXM diagnostic initialization from each saved SPTM phase image."""
from contextlib import closing
import ctypes as C
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import monitor_image_catalog_check as catalog
from sptm_loader_backing import LoaderBacking

HERE=Path(__file__).resolve().parent
Q=HERE.parents[3]
ROOT=Q/'sptm-entry-slot-tables/regions'
LIVE=Q/'sptm-boot-region-transition-live'
sys.path.insert(0,str(HERE.parent/'txm_log'))
import start_check as log


class Phase:
    """Use only this actor's own coalesced region rows and physical backing."""
    def __init__(self,case,saved,reader,*,root_children=3):
        self.reader=reader
        for span in saved['overlays']:
            reader.write(span['address'],bytes.fromhex(span['data']))
        base=case['barrier_image_base']
        def location(off,mode):
            hits={(r['VA'],r['PA']) for r in saved['translated_accesses']
                  if r['VA']==base+off and r['mode']==mode}
            (item,)=hits
            return item
        count_at=location(0xa5a58,'r')[1]
        rows_at=location(0xa5a60,'r')[1]
        count,=struct.unpack('<I',reader.read(count_at,4))
        assert count==catalog.load(ROOT/'original-products.json')['count']
        self.rows=[struct.unpack('<QQI',reader.read(rows_at+24*i,20)) for i in range(count)]
        self.header,last=location(0x65028,'w')
        self.header-=40
        assert self.pa(self.header,48)==last-40
        self.header_writes=[(r['VA']-self.header,r['bytes']) for r in saved['translated_accesses']
                            if r['mode']=='w' and self.header<=r['VA']<self.header+48]
        assert set(range(8,12))|set(range(16,48))=={
            i for off,n in self.header_writes for i in range(off,off+n)}
        # The XNU revision-2 carrier belongs to the saved loader. Its tree
        # range is an explicit input to the separate TXM diagnostic call.
        desc=catalog.load(ROOT.parent/'C-v1/descriptor-products.json')
        boot,=[row for row in desc['rows'] if row['name']=='BootArgs']
        raw=self.read(base+0xa5418+40*boot['index'],40)
        assert raw==bytes.fromhex(boot['raw'])
        self.boot_pa=struct.unpack_from('<Q',raw,16)[0]
        assert self.boot_pa+0x4000==case['source_top_constraint']
        self.tree,self.length=struct.unpack('<QI',reader.read(self.boot_pa+0x60,12))
        self.tree_pa=self.pa(self.tree,self.length)
        self.present=sum(max(0,min(self.tree_pa+self.length,a+len(data))-max(a,self.tree_pa))
                         for a,data in reader.overlays)
        assert 0<self.present<self.length
        assert self.read(self.tree,8)==struct.pack('<II',1,root_children)

    def pa(self,va,n):
        hits=[p+va-v for p,v,pages in self.rows if v and v<=va and va+n<=v+pages*0x4000]
        if len(hits)!=1:
            raise KeyError((hex(va),n))
        return hits[0]

    def read(self,va,n):
        return self.reader.read(self.pa(va,n),n)


def one(actor,case,saved,fn,start,raw,parsed,prior):
    with closing(LoaderBacking(case['plan'])) as reader:
        ram=Phase(case,saved,reader)
        status,out,reads=catalog.invoke(fn,ram,source=ram.header)
        assert status==0,(actor,status,reads[-1])
        identities={}
        for name,image in zip(('SPTM','TXM'),out.images):
            item=catalog.image_dict(image)
            assert all(prior['images'][name][k]==v for k,v in item.items())
            identities[name]=item
        assert hex(out.bootkc_header)==prior['bootkc_header']
        assert ram.read(out.bootkc_header,4)==bytes.fromhex('cffaedfe')
        txm=out.images[1]
        assert txm.unslid_base==log.B+0x4000
        image_base=txm.slid_base-0x4000
        # No DT mapping is installed. A new dereference will stop in Unicorn,
        # instead of reading a padded reservation as a complete live tree.
        result,seen=log.run_case(start,raw,parsed,b'',actor,tree=ram.tree,size=ram.length,
                                 image_base=image_base,loaded=ram)
        assert result['pc']=='0x207f0' and result['state']['dt']==ram.tree
        assert result['state']['dt_length']==ram.length
        return dict(images=identities,debug=hex(ram.header),debug_writes=len(ram.header_writes),
                    bootkc=hex(out.bootkc_header),regions=len(ram.rows),catalog_reads=len(reads),
                    dt_carrier=hex(ram.boot_pa),dt_known_bytes=ram.present,dt_range=ram.length,
                    txm_base=hex(image_base),txm_entry=hex(image_base+0x207b0),
                    txm_stop=hex(image_base+0x207f0),replay=result,unique_words=len(seen))


def main():
    case=catalog.load(ROOT/'input.json.gz')
    prior=catalog.load(LIVE/'monitor-image-catalog/catalog.json')
    raw,parsed=log.target(case['plan']['images']['TXM']['path'])
    saved={'target':catalog.load(ROOT/'phase/target.json.gz'),
           'C':catalog.load(ROOT/'C-v1/C.json.gz')['stages'][-1]}
    reports={}
    with tempfile.TemporaryDirectory() as tmp:
        so=Path(tmp)/'log.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                        str(HERE/'monitor_image_catalog.c'),str(log.HERE/'start.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so))
        fn=lib.vm_monitor_debug_catalog
        fn.argtypes=[catalog.Read,C.c_void_p,C.c_uint64,C.POINTER(catalog.Catalog)]
        start=lib.txm_log_start
        start.argtypes=[C.POINTER(t) for t in (log.State,log.U,log.Services,log.Y,log.Trace)]
        for record in prior['actor_results']:
            actor=record['actor']
            reports[actor]=one(actor,case,saved[actor],fn,start,raw,parsed,record)
    assert reports['target']==reports['C']
    out=LIVE/'monitor-log-handoff'
    out.mkdir(exist_ok=True)
    report=dict(status='PASS_MONITOR_LOG_HANDOFF',parent=str(ROOT),actors=reports,
                scope='Saved SPTM loader bytes, independently entered TXM diagnostic routine. '
                      'Explicit service responses and call frame. DT range publication only.')
    catalog.write(out/'checks.json',report)
    r=reports['target']
    print(report['status'],r['txm_entry'],r['txm_stop'],r['dt_known_bytes'],r['dt_range'],
          r['replay']['instructions'],r['replay']['logs'])


if __name__=='__main__':
    main()
