"""Original m1n1 ADT parse/build and actual HV.start publication block.

Raw property edits are explicit component operations: set raw bytes clears the
old high-level type binding, while delete retains the source KeyError behavior.
"""
from __future__ import annotations
import ast,contextlib,functools,io,sys
from pathlib import Path
from types import SimpleNamespace
import sptm_bootargs_source as pinned
HERE=pinned.HERE;P=pinned.P;Q=pinned.Q;PIN=pinned.PIN;SOURCE_ROOT=pinned.SOURCE_ROOT

@functools.lru_cache(maxsize=1)
def original_functions():
    sys.path.insert(0,str(SOURCE_ROOT.parent))
    from m1n1 import adt
    from m1n1.utils import align
    assert Path(adt.__file__).resolve()==(SOURCE_ROOT/'adt.py').resolve()
    path=SOURCE_ROOT/'hv/__init__.py';tree=ast.parse(path.read_text())
    cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='HV')
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name=='start')
    first=next(i for i,n in enumerate(method.body)if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='adt_blob'for t in n.targets))
    nodes=method.body[first:first+4]
    assert nodes[-1].lineno==2330 and isinstance(nodes[-2],ast.Assert)
    code=compile(ast.Module(body=nodes,type_ignores=[]),str(path),'exec')
    return adt,align,code,dict(commit=PIN,license='GPL-2.0-or-later',parser=str(SOURCE_ROOT/'adt.py'),
        original_functions=['ADTNodeStruct.parse','ADTNode.__init__','ADTNode.build','HV.start:2327-2330'],
        publication_source=str(path),first_line=nodes[0].lineno,last_line=nodes[-1].end_lineno)

def encode_node(properties,children=()):
    """Use only the existing SecureDT raw input geometry, without old fixtures."""
    path=HERE/'secure_dt_check.py';tree=ast.parse(path.read_text())
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='encode_node')
    import struct
    ns=dict(struct=struct);exec(compile(ast.Module(body=[node],type_ignores=[]),str(path),'exec'),ns)
    return ns['encode_node'](properties,children)

def apply_edits(tree,edits):
    for index,edit in enumerate(edits):
        node=tree if edit['path']in ('','/')else tree[edit['path']]
        name=edit['key']
        if edit.get('kind','set-raw')=='delete':del node._properties[name]
        elif edit.get('kind','set-raw')=='set-raw':
            node._properties[name]=bytes.fromhex(edit['data'])
            node._types.pop(name,None)
        else:raise ValueError('unsupported raw edit kind')
    return tree

def source_publish(raw,edits,*,address=None,capacity=None,reject_write=False):
    adt,align,code,receipt=original_functions();log=io.StringIO();err=io.StringIO()
    writes=[];pending=None;phase='original ADT parse';built_size=None;parsed=False
    ctx=SimpleNamespace(iface=SimpleNamespace())
    def write(destination,data):
        if reject_write:raise RuntimeError('explicit publication backing unavailable')
        writes.append(dict(address=destination,length=len(data),data=bytes(data).hex()))
    ctx.iface.writemem=write
    if address is not None:ctx.adt_base=address
    ba=SimpleNamespace()
    if capacity is not None:ba.devtree_size=capacity
    ctx.u=SimpleNamespace(ba=ba)
    ns=dict(self=ctx,align=align)
    with contextlib.redirect_stdout(log),contextlib.redirect_stderr(err):
        try:
            ctx.adt=adt.ADTNode(adt.ADTNodeStruct.parse(bytes(raw)))
            parsed=True;phase='explicit raw property edits'
            apply_edits(ctx.adt,edits)
            phase='original build/assert/publication'
            exec(code,ns)
        except Exception as e:pending=dict(kind=type(e).__name__,detail=str(e),phase=phase)
    if 'adt_blob'in ns:built_size=len(ns['adt_blob'])
    return dict(status='PENDING'if pending else'PUBLISHED',writes=writes,pending=pending,
                parsed=parsed,built_size=built_size,source=receipt,
                stdout=log.getvalue(),stderr=err.getvalue(),native_boot_admission=False,
                input_role='explicit source-prefix/template ADT; not native finalDT')
