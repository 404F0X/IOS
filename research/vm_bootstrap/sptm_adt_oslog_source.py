"""Actual fixed m1n1 _remove_oslog, with original ADT parsing/building."""
from __future__ import annotations
import ast,contextlib,functools,io
from types import SimpleNamespace
import sptm_adt_source as adt_source
HERE=adt_source.HERE;P=adt_source.P;Q=adt_source.Q;PIN=adt_source.PIN

@functools.lru_cache(maxsize=1)
def original_method():
    path=adt_source.SOURCE_ROOT/'hv/__init__.py';tree=ast.parse(path.read_text())
    cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV')
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=='_remove_oslog')
    ns={};exec(compile(ast.Module(body=[method],type_ignores=[]),str(path),'exec'),ns)
    return ns['_remove_oslog'],dict(commit=PIN,license='GPL-2.0-or-later',file=str(path),
        function='HV._remove_oslog',first_line=method.lineno,last_line=method.end_lineno)

def segment_state(tree):
    def value(v):
        if isinstance(v,bytes):return dict(type='bytes',data=v.hex())
        return dict(type=type(v).__name__,value=v)
    def descend(node):
        yield node
        for child in node:yield from descend(child)
    return [dict(path=n._path,properties={k:value(n._properties[k])for k in ('segment-names','segment-ranges')if k in n._properties})
            for n in descend(tree)if any(k in n._properties for k in ('segment-names','segment-ranges'))]

def source_transform(raw):
    """Return the live original object and its complete/partial raw snapshot.

    On failure, names already assigned and earlier nodes remain in `tree`.
    `raw` is a diagnostic serialization of that retained object, not a boot
    publication. A caller must check status before continuing the loader.
    """
    adt,_,_,_=adt_source.original_functions();method,receipt=original_method()
    tree=None;pending=None;before=[];after=[];wire=None;snapshot_pending=None
    log=io.StringIO();err=io.StringIO();phase='original ADT parse'
    with contextlib.redirect_stdout(log),contextlib.redirect_stderr(err):
        try:
            tree=adt.ADTNode(adt.ADTNodeStruct.parse(bytes(raw)))
            before=segment_state(tree);phase='original _remove_oslog'
            method(SimpleNamespace(adt=tree))
        except Exception as e:pending=dict(phase=phase,kind=type(e).__name__,detail=str(e))
        if tree is not None:
            after=segment_state(tree)
            try:wire=tree.build()
            except Exception as e:snapshot_pending=dict(kind=type(e).__name__,detail=str(e))
    return dict(status='PENDING'if pending or snapshot_pending else'TRANSFORMED',tree=tree,raw=wire,
                pending=pending,snapshot_pending=snapshot_pending,before=before,after=after,
                stdout=log.getvalue(),stderr=err.getvalue(),source=receipt,native_finalDT=False)

def source_publish(transformed,*,address,capacity):
    """Run original HV.start publication block on the retained original object."""
    writes=[];pending=None;log=io.StringIO();err=io.StringIO()
    if transformed['status']!='TRANSFORMED':return dict(status='SKIPPED',writes=[],pending=transformed['pending'])
    def write(a,data):writes.append(dict(address=a,length=len(data),data=bytes(data).hex()))
    _,align,code,_=adt_source.original_functions()
    obj=SimpleNamespace(adt=transformed['tree'],adt_base=address,
                        u=SimpleNamespace(ba=SimpleNamespace(devtree_size=capacity)),iface=SimpleNamespace(writemem=write))
    with contextlib.redirect_stdout(log),contextlib.redirect_stderr(err):
        try:exec(code,dict(self=obj,align=align))
        except Exception as e:pending=dict(kind=type(e).__name__,detail=str(e))
    return dict(status='PENDING'if pending else'PUBLISHED',writes=writes,pending=pending,stdout=log.getvalue(),stderr=err.getvalue())

def record(transformed):
    return {k:(v.hex()if isinstance(v,bytes)else v)for k,v in transformed.items()if k!='tree'}
