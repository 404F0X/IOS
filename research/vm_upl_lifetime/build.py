"""Real context writer, inlined UPL publication, and swapout callback body."""
import ast
import hashlib
import json
import pathlib
import subprocess
import sys
import textwrap
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import *
HERE = pathlib.Path(__file__).resolve().parent
pageout = '--pageout' in sys.argv
if pageout: sys.argv.remove('--pageout')
acquisition = '--acquisition' in sys.argv or pageout
if '--acquisition' in sys.argv: sys.argv.remove('--acquisition')
io_caller = '--io-caller' in sys.argv or acquisition
if '--io-caller' in sys.argv: sys.argv.remove('--io-caller')
allocator = '--allocator-lifetime' in sys.argv or io_caller
if '--allocator-lifetime' in sys.argv: sys.argv.remove('--allocator-lifetime')
continuing = '--continue-lifetime' in sys.argv or allocator
if '--continue-lifetime' in sys.argv: sys.argv.remove('--continue-lifetime')
sys.path.insert(0, str(HERE.parents[0] / 'vm_upl_target'))
from inputs import P, OUT, B, read, bounds

D = P / 'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
lift = P / 'vm-vfs-upl/evidence/target/r40-upl-fault-return/lift.py'
pure = lift.read_text().replace('elif o.ext==ARM64_EXT_UXTB:', "elif o.ext==ARM64_EXT_UXTH:v=f'(uint64_t)(uint16_t)({v})'\n elif o.ext==ARM64_EXT_UXTB:")
ns=dict(globals())
exec(compile(ast.Module(body=[n for n in ast.parse(pure).body if isinstance(n, ast.FunctionDef)], type_ignores=[]), str(lift), 'exec'),ns)
source = (D/'build.py').read_text()
loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='i' and isinstance(n.iter,ast.Name) and n.iter.id=='decoded')
translate = textwrap.dedent(ast.get_source_segment(source,loop))
translate=translate.replace("i.mnemonic=='ldset'", "i.mnemonic in ('ldset','ldseth')")
translate=translate.replace("width=4 if i.op_str.startswith('w') else 8", "width=2 if i.mnemonic=='ldseth' else 4 if i.op_str.startswith('w') else 8")
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
cases=[]; unsupported=[]; calls=set(); emitted=set(); receipts=[]
spans = [('swapout-context-writer-window', B+0x80b8d48, B+0x80b8d80),
         ('vm_swapfile_io', *bounds(B+0x8500bd0)),
         ('vm_swapout_iodone', *bounds(B+0x80b9964)),
         ('upl_deallocate-reused', *bounds(B+0x80f96a8))]
if continuing:
    spans += [('lck_mtx_unlock_contended-existing-translator', *bounds(B+0x802ca00)),
              ('upl_destroy-existing-translator', *bounds(B+0x80f9834)),
              ('lck_mtx_destroy-existing-translator', *bounds(B+0x802bc84)),
              ('lck_grp_decr-nonfree-prefix', B+0x802b7f4, B+0x802b838)]
if allocator:
    from allocator_spans import allocator_spans
    extra,allocator_receipt=allocator_spans(P,B,bounds,read,spans)
    spans+=extra
    (OUT/'allocator-reuse.json').write_text(json.dumps(allocator_receipt,indent=2))
if io_caller:
    spans += [('vm_swap_put', *bounds(B+0x80b72c0)),
              ('vnode_getwithref-vget_internal-inline', *bounds(B+0x81a50d4)),
              ('vnode_getiocount', *bounds(B+0x819df64))]
if acquisition:
    from acquisition_spans import acquisition_spans
    extra,acquisition_receipt=acquisition_spans(P,B,bounds,read,spans)
    spans+=extra
    (OUT/'acquisition-reuse.json').write_text(json.dumps(acquisition_receipt,indent=2))
if pageout:
    spans += [('vnode_pageout', *bounds(B+0x84fbd4c)),
              ('vfs_context_current', *bounds(B+0x8090af4))]
for name,va,end in spans:
    raw=read(va,end-va); data=raw; off=0; decoded=list(cs.disasm(data,va)); words=[]
    exec(compile(translate,str(D/'build.py')+':existing-translation-loop','exec'))
    receipts.append(dict(name=name, entry=hex(va),end=hex(end),sha256=hashlib.sha256(data).hexdigest(),words=words))
assert not unsupported,unsupported
(OUT/'lifted.inc').write_text('\n'.join(cases))
for name in ('map.c','map.h'): (OUT/name).write_bytes((D/name).read_bytes())
(OUT/'source-receipt.json').write_text(json.dumps(dict(functions=receipts,unsupported=unsupported),indent=2))
(OUT/'target.asm').write_text('\n\n'.join('\n'.join(' '.join(w) for w in r['words']) for r in receipts))
builds=[]
for src,dest in ((OUT/'map.c',OUT/'map.so'),(HERE/'readable.c',OUT/'readable.so')):
    argv=['cc','-shared','-fPIC','-O1','-o',str(dest),str(src)]
    if io_caller and src==HERE/'readable.c':argv.append(str(HERE/'io_caller_readable.c'))
    if acquisition and src==HERE/'readable.c':argv.append(str(HERE/'acquisition_readable.c'))
    if pageout and src==HERE/'readable.c':argv.append(str(HERE/'pageout_readable.c'))
    result=subprocess.run(argv,capture_output=True,text=True,timeout=45)
    builds.append(dict(argv=argv,returncode=result.returncode,stderr=result.stderr))
report=dict(new_words=sum(len(r['words']) for r in receipts if not r['name'].endswith('reused')),reused_words=99,builds=builds)
if continuing:
    report=dict(added_mapped_words=sum(len(r['words']) for r in receipts[4:]),
                prior_mapped_words=241,builds=builds,
                note='Existing translator reused for lock/destroy bodies; only the new continuation case runs.')
if allocator:
    report=dict(added_allocator_words=allocator_receipt['added_words'],prior_mapped_words=577,
                builds=builds,coverage='accepted R26 allocator windows reachable from actual kfree_ext')
if io_caller:
    report=dict(added_caller_words=sum(len(r['words']) for r in receipts[-3:]),
                prior_mapped_words=824,builds=builds,
                coverage='complete vm_swap_put, vnode_getwithref and vnode_getiocount target functions')
if acquisition:
    report=dict(added_acquisition_words=acquisition_receipt['added_words'], builds=builds,coverage='whole target vm_map_create_upl and vm_object_iopl_request; reused accepted dependency windows')
if pageout:
    report=dict(added_pageout_words=sum(len(r['words']) for r in receipts[-2:]), builds=builds,coverage='complete vnode_pageout and checked vfs_context_current; actual inlined VNOP_PAGEOUT dispatch')
(OUT/'build-result.json').write_text(json.dumps(report,indent=2));print(json.dumps(report))
assert all(b['returncode']==0 for b in builds)
