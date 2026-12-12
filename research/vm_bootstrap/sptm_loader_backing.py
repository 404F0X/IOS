"""Sparse physical bytes produced by source-bound loader image slices.

Accepts loader_layout rows (name/base/length/allocation/descriptor). File
extents remain file-backed, MachO.prepare_image gaps are zero, alignment
padding and reserved runtime blobs stay unknown until an actual write.
No historical LAB RAM, CPU state or completed page table is accepted.
"""
from __future__ import annotations
from bisect import bisect_right
from pathlib import Path

class Unbacked(RuntimeError):
    def __init__(self,address,width,reason):
        self.address=address;self.width=width;self.reason=reason
        super().__init__(f'{address:#x}/{width}: {reason}')

class LoaderBacking:
    def __init__(self,plan):
        abi=plan['allocation_abi'];self.base=abi['guest_base'];self.capacity=abi['capacity'];self.physical_base=abi['physical_base']
        self.rows=sorted(plan['rows'],key=lambda row:row['base'])
        self.starts=[row['base']for row in self.rows];self.overlays=[];self.overlay_starts=[];self.handles={}
        end=self.base
        for row in self.rows:
            assert self.base<=row['base']and end<=row['base']
            assert 0<=row['length']<=row['allocation']
            end=row['base']+row['allocation'];assert end<=self.base+self.capacity
            descriptor=row['descriptor'];assert descriptor['length']==row['length']
            previous=0
            for extent in descriptor.get('extents',[]):
                assert previous<=extent['offset']and extent['length']>=0
                previous=extent['offset']+extent['length'];assert previous<=row['length']

    def _bounds(self,address,width):
        if width<0 or address<self.base or address+width>self.base+self.capacity:
            raise Unbacked(address,width,'outside explicit physical capacity')

    def _file(self,path,offset,width):
        path=str(Path(path));handle=self.handles.get(path)
        if handle is None:handle=open(path,'rb');self.handles[path]=handle
        handle.seek(offset);data=handle.read(width)
        if len(data)!=width:raise Unbacked(offset,width,'source file extent truncated')
        return data

    def _source(self,address,width):
        parts=[];end=address+width
        while address<end:
            index=bisect_right(self.starts,address)-1
            if index<0:raise Unbacked(address,end-address,'no produced loader row')
            row=self.rows[index];offset=address-row['base']
            if offset>=row['length']:
                reason='unwritten alignment padding'if offset<row['allocation']else'no produced loader row'
                raise Unbacked(address,end-address,reason)
            descriptor=row['descriptor'];limit=min(end-address,row['length']-offset);extent=None
            for item in descriptor.get('extents',[]):
                if item['offset']<=offset<item['offset']+item['length']:
                    extent=item;limit=min(limit,item['offset']+item['length']-offset);break
                if item['offset']>offset:limit=min(limit,item['offset']-offset);break
            if extent is not None:
                data=self._file(descriptor['source'],extent['file_offset']+offset-extent['offset'],limit)
            elif descriptor.get('gaps')=='zero-fill from MachO.prepare_image':data=bytes(limit)
            else:raise Unbacked(address,limit,'runtime or reserved bytes not produced')
            parts.append(data);address+=limit
        return b''.join(parts)

    def read(self,address,width):
        self._bounds(address,width);parts=[];end=address+width
        while address<end:
            index=bisect_right(self.overlay_starts,address)-1
            if index>=0:
                start,data=self.overlays[index]
                if address<start+len(data):
                    n=min(end-address,start+len(data)-address);parts.append(data[address-start:address-start+n]);address+=n;continue
            following=index+1;limit=end
            if following<len(self.overlays):limit=min(limit,self.overlays[following][0])
            parts.append(self._source(address,limit-address));address=limit
        return b''.join(parts)

    def write(self,address,data):
        data=bytes(data);self._bounds(address,len(data))
        if not data:return
        end=address+len(data);rows=[]
        for start,old in self.overlays:
            stop=start+len(old)
            if stop<=address or start>=end:rows.append((start,old));continue
            if start<address:rows.append((start,old[:address-start]))
            if stop>end:rows.append((end,old[end-start:]))
        rows.append((address,data));rows.sort(key=lambda row:row[0]);merged=[]
        for start,payload in rows:
            if merged and merged[-1][0]+len(merged[-1][1])==start and merged[-1][0]//4096==start//4096 and len(merged[-1][1])+len(payload)<=4096:
                old_start,old_data=merged[-1];merged[-1]=(old_start,old_data+payload)
            else:merged.append((start,payload))
        self.overlays=merged;self.overlay_starts=[row[0]for row in merged]

    def state(self):
        return dict(load_base=self.base,physical_base=self.physical_base,capacity=self.capacity,produced_rows=len(self.rows),
            overlay_bytes=sum(len(data)for _,data in self.overlays),
            overlays=[dict(address=start,data=data.hex())for start,data in self.overlays],
            allocation_padding='unknown until written',native_boot_admission=False)

    def close(self):
        for handle in self.handles.values():handle.close()
        self.handles.clear()
