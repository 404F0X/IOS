"""Pinned community parser and whole BootArgs writer; explicit raw function ABI."""
from __future__ import annotations
import ast,contextlib,functools,io,struct,sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1];P=ROOT.parent/'recovered-artifacts';Q=ROOT.parents[1]
PIN='1c6e5d8914628250709350418546f6bdc426f8cd'
SOURCE_ROOT=P/'sources'/('m1n1-'+PIN)/'proxyclient/m1n1'

@dataclass(frozen=True)
class Layout:
    phys_base:int
    mem_size:int
    adt_base:int
    guest_base:int
    bootargs_off:int
    top_of_kernel_data:int

def fields(revision):
    """Public wire ranges, including original Construct Padding reads."""
    n=256 if revision<=1 else 608 if revision==2 else 1024
    return [('revision',0,2),('version',2,2),('padding0',4,4),
            ('virt_base',8,8),('phys_base',16,8),('mem_size',24,8),
            ('top_of_kernel_data',32,8),
            *[('video.'+k,40+i*8,8)for i,k in enumerate(('base','display','stride','width','height','depth'))],
            ('machine_type',88,4),('padding1',92,4),('devtree',96,8),
            ('devtree_size',104,4),('cmdline',108,n),('padding2',108+n,4),
            ('boot_flags',112+n,8),('mem_size_actual',120+n,8)]

@functools.lru_cache(maxsize=1)
def original_functions():
    sys.path.insert(0,str(SOURCE_ROOT.parent))
    from m1n1 import tgtypes
    assert Path(tgtypes.__file__).resolve()==(SOURCE_ROOT/'tgtypes.py').resolve()
    path=SOURCE_ROOT/'hv/__init__.py';tree=ast.parse(path.read_text())
    cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV')
    node=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=='_write_boot_args')
    ns={k:getattr(tgtypes,k)for k in ('BootArgs_r1','BootArgs_r2','BootArgs_r3')}
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),ns)
    return ns,dict(commit=PIN,license='GPL-2.0-or-later',writer=str(path),
                   writer_function='HV._write_boot_args',first_line=node.lineno,last_line=node.end_lineno,
                   structures=str(SOURCE_ROOT/'tgtypes.py'),native_boot_admission=False)

def schema(revision):
    ns,_=original_functions()
    if not 0<=revision<=3:raise ValueError('unsupported BootArgs revision')
    return ns['BootArgs_r'+str(max(1,revision))]

def source_tba(tba,layout,*,reject_write=False):
    """Actual unmodified writer on explicit private tba; no field defaults."""
    ns,receipt=original_functions();writes=[];log=io.StringIO()
    def write(address,data):
        if reject_write:raise RuntimeError('explicit publication backing unavailable')
        writes.append(dict(address=address,length=len(data),data=bytes(data).hex()))
    obj=SimpleNamespace(tba=tba,iface=SimpleNamespace(writemem=write),
                        **{k:getattr(layout,k)for k in Layout.__dataclass_fields__ if k!='top_of_kernel_data'})
    pending=None
    with contextlib.redirect_stdout(log):
        try:ns['_write_boot_args'](obj,layout.top_of_kernel_data)
        except Exception as e:pending=dict(kind=type(e).__name__,detail=str(e),phase='original writer/build/publication')
    if pending is None and not writes:pending=dict(kind='unsupported revision',phase='original writer',detail='original branch issued no write')
    return dict(status='PENDING'if pending else'WRITTEN',writes=writes,pending=pending,
                log=log.getvalue(),source=receipt,original_writer_executed=True,native_boot_admission=False)

def source_write(raw,layout,*,reject_write=False):
    """Original parse -> whole original writer -> actual captured write bytes."""
    raw=bytes(raw)
    if len(raw)<2:return dict(status='PENDING',writes=[],pending=dict(kind='missing raw bytes',field='revision',offset=0,width=2,available=len(raw)),original_writer_executed=False,native_boot_admission=False)
    revision=struct.unpack_from('<H',raw)[0]
    if revision>3:return dict(status='PENDING',writes=[],pending=dict(kind='unsupported revision',revision=revision,offset=0,width=2),original_writer_executed=False,native_boot_admission=False)
    wire=schema(revision)
    try:tba=wire.parse(raw)
    except Exception as e:
        missing=next(((n,o,w)for n,o,w in fields(revision)if len(raw)<o+w),None)
        pending=dict(kind=type(e).__name__,detail=str(e),phase='original parse')
        if missing:pending.update(field=missing[0],offset=missing[1],width=missing[2],available=max(0,len(raw)-missing[1]),required_size=wire.sizeof())
        return dict(status='PENDING',writes=[],pending=pending,original_writer_executed=False,native_boot_admission=False)
    result=source_tba(tba,layout,reject_write=reject_write)
    result.update(revision=revision,parsed_size=wire.sizeof(),caller_raw_size=len(raw))
    return result
