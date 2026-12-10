import pathlib,json,struct,hashlib,re
D=pathlib.Path(__file__).resolve().parent;R=D.parent.parent;K=R.parent/'firmware/sptm.t8132.release.im4p.payload'
meta=json.loads((D.parent/'sptm.t8132.release.im4p.payload.json').read_text());rows=[]
with K.open('rb') as f:
 for line in (D.parent/'sptm-complete.asm').read_text().splitlines():
  match=re.match(r'([0-9a-f]{16}) ([0-9a-f]{8}) (.*)',line)
  if not match:continue
  va=int(match[1],16);off=va-0xfffffff027000000
  if not (0x61904<=off<0x61d94 or off==0x64400):continue
  s=next(s for s in meta['segments'] if s['va']<=va and va+4<=s['va']+s['filesize']);fo=s['offset']+va-s['va'];f.seek(fo);raw=f.read(4);assert raw.hex()==match[2]
  rows.append(dict(va=hex(va),file_offset=hex(fo),raw=raw.hex(),instruction=match[3]))
out=dict(image=str(K),size=K.stat().st_size,reused_sha256=meta['sha256'],words=rows,source_bindings={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [D/'return_prefix.py',D.parent/'txm-sptm-boundary-r170/return_prefix.py',D/'save.py',D/'connection.py']})
(D/'raw.json').write_text(json.dumps(out,indent=2)+'\n');print('actual word comparisons',len(rows))
