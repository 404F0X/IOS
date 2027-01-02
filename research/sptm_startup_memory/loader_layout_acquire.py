"""Acquire only pinned loader text and the small target StaticTrustCache.

Uses the accepted target ZIP index/BuildManifest; never downloads whole IPSW or
payload images. Already present source artifacts are retained.
"""
import argparse,hashlib,json,plistlib,struct,urllib.request,zlib
from pathlib import Path
from research.sptm_startup_memory.loader_layout import PIN

def acquire(artifact,out):
    out.mkdir(parents=True,exist_ok=True)
    for source,dest in(('hv/__init__.py','pinned_hv.py'),('macho.py','pinned_macho.py'),
                        ('utils.py','pinned_utils.py'),('bootmem.py','pinned_bootmem.py')):
        path=out/dest
        if not path.exists():
            url=f'https://raw.githubusercontent.com/AsahiLinux/m1n1/{PIN}/proxyclient/m1n1/{source}'
            with urllib.request.urlopen(url,timeout=30)as r:data=r.read(1024*1024+1)
            if len(data)>1024*1024:raise ValueError('pinned source size cap')
            path.write_bytes(data)
    target=artifact/'vm-vfs-upl/evidence/target';manifest=plistlib.loads((target/'BuildManifest.plist').read_bytes())
    identity=next(i for i in manifest['BuildIdentities']if i['Info']['DeviceClass']=='j717ap')
    name=identity['Manifest']['StaticTrustCache']['Info']['Path']
    entry=json.loads((target/'entries.json').read_text())[name]
    if not 0<entry['size']<=1024*1024 or not 0<entry['compressed']<=1024*1024:raise ValueError('small TrustCache cap')
    path=out/'StaticTrustCache.im4p'
    if path.exists():
        data=path.read_bytes()
        if len(data)!=entry['size']or zlib.crc32(data)&0xffffffff!=entry['crc32']:raise ValueError('cached TrustCache identity')
        return
    url=json.loads((target/'metadata.json').read_text())['url'];requests=[]
    def get(start,n):
        request=urllib.request.Request(url,headers={'Range':f'bytes={start}-{start+n-1}'})
        with urllib.request.urlopen(request,timeout=30)as r:
            if r.status!=206 or r.headers.get('Content-Range')!=f'bytes {start}-{start+n-1}/8169762856':raise ValueError('IPSW range response')
            data=r.read(n+1)
        if len(data)!=n:raise ValueError('IPSW range length')
        requests.append([start,n]);return data
    header=get(entry['offset'],30)
    if header[:4]!=b'PK\x03\x04':raise ValueError('ZIP local entry')
    nl,el=struct.unpack_from('<HH',header,26);data=get(entry['offset']+30+nl+el,entry['compressed'])
    if entry['method']==8:data=zlib.decompress(data,-15)
    elif entry['method']!=0:raise ValueError('ZIP compression')
    if len(data)!=entry['size']or zlib.crc32(data)&0xffffffff!=entry['crc32']:raise ValueError('ZIP CRC/length')
    path.write_bytes(data)
    (out/'trustcache-source.json').write_text(json.dumps(dict(url=url,zip_entry=name,entry=entry,requests=requests,
        sha256=hashlib.sha256(data).hexdigest()),indent=2)+'\n')

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--artifact-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);a=parser.parse_args();acquire(a.artifact_root,a.output)
