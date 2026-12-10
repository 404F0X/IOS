import tarfile,pathlib,json
out=pathlib.Path('runs/apfs-context/public');out.mkdir(parents=True,exist_ok=True)
receipt=[]
with tarfile.open('runs/vm-upl-lifetime/xnu-10063.141.1.tar.gz') as archive:
 for suffix in ('bsd/vfs/vfs_subr.c','bsd/vfs/vfs_context.c','bsd/vfs/vfs_vnops.c','osfmk/kern/kalloc.c','osfmk/kern/zalloc.c'):
  members=[m for m in archive.getmembers() if m.name.endswith('/'+suffix)]
  for m in members:
   data=archive.extractfile(m).read();dest=out/suffix;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
   hits=[(i,l.strip()) for i,l in enumerate(data.decode().splitlines(),1) if 'vfs_context_create(' in l or 'VNOP_IOCTL(' in l or 'zalloc_cached_fast(' in l or 'zalloc_fastpath(' in l]
   print(suffix,hits[:15]);receipt.append(dict(archive_member=m.name,local=str(dest),relevant_lines=hits))
pathlib.Path('runs/apfs-context/public-source.json').write_text(json.dumps(receipt,indent=2))
import pathlib,tarfile,json
out=pathlib.Path('runs/apfs-context/public');matches=[]
with tarfile.open('runs/vm-upl-lifetime/xnu-10063.141.1.tar.gz') as ar:
 for m in ar.getmembers():
  if '/bsd/vfs/' not in m.name or not m.name.endswith('.c'):continue
  data=ar.extractfile(m).read()
  if b'\nvfs_context_create(' not in data and b'\nVNOP_IOCTL(' not in data:continue
  relative=m.name.split('/',1)[1];p=out/relative;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
  rows=[(i,l.strip()) for i,l in enumerate(data.decode().splitlines(),1) if l.startswith(('vfs_context_create(', 'VNOP_IOCTL('))]
  matches.append(dict(path=str(p),definitions=rows));print(str(p),rows)
pathlib.Path('runs/apfs-context/public-definitions.json').write_text(json.dumps(matches,indent=2))
