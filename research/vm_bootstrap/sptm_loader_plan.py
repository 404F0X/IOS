"""Source-driven m1n1 loader prefix; source files plus one explicit heap/RAM ABI.

Only pure data functions are reused from loader_layout.py. No historical
BootBacking, LAB CPU state, completed layout, or architecture module imports.
"""
from __future__ import annotations
import ast,copy,functools,struct
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
ARTIFACT=ROOT.parent/'recovered-artifacts';RESULT_ROOT=ROOT.parents[1]
PIN='1c6e5d8914628250709350418546f6bdc426f8cd';ALIGN=0x4000;GAP=32<<20
SOURCE_ROOT=ARTIFACT/'sources'/('m1n1-'+PIN)/'proxyclient'/'m1n1'

@functools.lru_cache(maxsize=1)
def data_functions():
 source=HERE.parent/'sptm_startup_memory/loader_layout.py';tree=ast.parse(source.read_text())
 names={'align','macho','image_slice','macho_parts','bundle','im4p_payload','loader_property_name','serialize_loader_fields','runtime_dt'}
 nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name in names]
 order=next(ast.literal_eval(n.value)for n in tree.body if isinstance(n,ast.Assign)and any(isinstance(x,ast.Name)and x.id=='ORDER'for x in n.targets))
 ns=dict(Path=Path,struct=struct,ALIGN=ALIGN)
 exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),str(source)+':pure-functions-only','exec'),ns)
 ns['ORDER']=order;return ns

def _path(value):return str(Path(value).resolve())

def static_module_input(path):
 """Describe an IPSW file without treating it as iBoot's in-memory directory.

 Record sizes follow blacktop/ipsw internal/commands/fw/trustcache.go,
 commit 3131ba714bbfa1c6b3b75998b637d265621fbae7. Other file layouts stay
 unclassified. The planner copies only the bytes in the existing file.
 """
 desc=data_functions()['im4p_payload'](Path(path).resolve())
 desc.update(role='explicit software file choice; native runtime TrustCache source remains unknown',
             input_kind='unclassified IM4P payload',runtime_directory_observed=False)
 with Path(desc['source']).open('rb') as f:
  f.seek(desc['extents'][0]['file_offset'])
  head=f.read(min(24,desc['length']))
 if len(head)==24:
  version,entries=struct.unpack('<I16xI',head)
  if version==2 and desc['length']==24+24*entries:
   desc.update(input_kind='standalone v2 module',module_entries=entries,
               module_header_bytes=24,entry_bytes=24)
 return desc

def _runtime(value):
 if isinstance(value,(str,Path)):
  p=Path(value).resolve();n=p.stat().st_size
  return dict(length=n,source=str(p),extents=[dict(offset=0,file_offset=0,length=n)],role='explicit runtime blob byte provider')
 if not isinstance(value,dict)or type(value.get('length'))is not int or not 0<=value['length']<1<<64:raise ValueError('runtime blob needs a length/source/extents descriptor or file')
 return copy.deepcopy(value)

def plan_loader(*,firmware_root=None,kernel=None,sptm=None,txm=None,cl4=None,
                trustcache=None,dt=None,dt_capacity=None,heap_top=None,ram_end=None,
                runtime_blobs=None,runtime_inventory_complete=False):
 """Plan sequential physical placement; None heap/RAM retains the first input.

 cl4=False selects the original no-bundle branch. dt is an explicit template
 path or bytes; its row is reserved, not filled. runtime_blobs are named file
 or sparse descriptors. Native heap/RAM/blob values are never inferred.
 """
 fw=Path(firmware_root).resolve()if firmware_root is not None else ARTIFACT/'firmware';f=data_functions()
 paths=dict(BootKC=Path(kernel)if kernel is not None else fw/'build-21G93/kernel/kernelcache.release.ipad16.payload',
  SPTM=Path(sptm)if sptm is not None else fw/'sptm.t8132.release.im4p.payload',
  TXM=Path(txm)if txm is not None else fw/'txm.iphoneos.release.im4p.payload')
 images={name:f['macho'](Path(path).resolve())for name,path in paths.items()};parts={}
 for name,image in images.items():parts.update(f['macho_parts'](image,name))
 cl4_info=None
 if cl4 is not False:
  cl4_path=Path(cl4)if cl4 is not None else fw/'exclavecore_bundle.t8132.RELEASE.im4p.payload'
  cl4_info,bp=f['bundle'](cl4_path.resolve());parts.update(bp)
 else:parts['CL4-dummypage']=dict(length=ALIGN,source='pinned source bytes(0x4000)',extents=[],gaps='zero-fill from MachO.prepare_image',role='explicit no-bundle source branch')
 tc=Path(trustcache)if trustcache is not None else RESULT_ROOT/'sptm-loader-layout/StaticTrustCache.im4p'
 parts['TrustCache']=static_module_input(tc)
 dt=fw/'DeviceTree.j717ap.im4p.payload'if dt is None else dt
 if isinstance(dt,(bytes,bytearray,memoryview)):
  raw_dt=bytes(dt);dt_input=dict(kind='explicit-bytes',bytes=raw_dt.hex(),length=len(raw_dt))
 else:
  dt=Path(dt).resolve();raw_dt=dt.read_bytes();dt_input=dict(kind='explicit-file',source=str(dt),length=len(raw_dt))
 size=f['align'](len(raw_dt))if dt_capacity is None else dt_capacity
 if type(size)is not int or size< len(raw_dt)or size%ALIGN:raise ValueError('explicit DT capacity must cover template and be16KiB aligned')
 dt_input.update(capacity=size,native_runtime_devtree_size_known=False)
 parts['DeviceTree']=dict(length=size,source=dt_input.get('source','explicit template bytes'),extents=[],gaps='unknown until later ADT serialization',role='reservation only; original DeviceTree branch writes no bytes')
 parts['BootArgs']=dict(length=ALIGN,source='pinned BootArgs reservation',extents=[],role='reservation only')
 runtime_blobs={}if runtime_blobs is None else runtime_blobs
 forbidden=set(parts)&set(runtime_blobs)
 if forbidden:raise ValueError(('runtime blobs cannot override original image pieces',sorted(forbidden)))
 for name,value in runtime_blobs.items():parts[name]=_runtime(value)
 order=list(f['ORDER'])
 if cl4 is False:
  order=[n for n in order if n not in('CL4-rx','CL4-ro','CL4-rw','CL4-le')];order.insert(order.index('SPTM-le')+1,'CL4-dummypage')
 # The real source scans additional BOOT_BLOBS before appending BootArgs.
 extra_order=('SEPPatches','uStuff','RAMDisk','SPTMDebug','ExclaveOSIntegrityCatalog','ExclaveOSTrustCache')
 for name in extra_order:
  if name in runtime_blobs:order.insert(order.index('BootArgs'),name)
 plan=dict(format='source-driven-m1n1-loader-prefix-v1',native_boot_admission=False,source_commit=PIN,
  source_function='proxyclient/m1n1/hv/__init__.py:HV.load_macos_sptm',source_prepare_image='proxyclient/m1n1/macho.py:MachO.prepare_image',
  source_code_root=str(SOURCE_ROOT),text_patching=False,images=images,bundle=cl4_info,device_tree_input=dt_input,
  trustcache_choice='explicit software file provider',parts=parts,order=order,rows=[],memory_map={},computed_unpublished={},
  allocation_abi=dict(physical_base=heap_top,guest_base=None,capacity=None,heap_top=heap_top,ram_end=ram_end,guest_gap=GAP),
  used=0,complete=False,published_late_fields=False,next_required_input=None,frontier=None)
 def stop(status,name,**kw):
  plan.update(status=status,next_required_input=name,frontier=dict(name=name,**kw));return plan
 if heap_top is None:return stop('NEED_RUNTIME_INPUT','heap_top',kind='runtime_heap',source='_prepare_load:1766')
 if type(heap_top)is not int or heap_top<0 or heap_top%ALIGN or heap_top+GAP>=1<<64:raise ValueError('explicit aligned heap_top ABI')
 base=heap_top+GAP;plan['allocation_abi']['guest_base']=base
 if ram_end is None:return stop('NEED_RUNTIME_INPUT','ram_end',kind='runtime_RAM',source='_prepare_load mem_top/BootArgs physical memory input')
 if type(ram_end)is not int or ram_end<=heap_top or ram_end>1<<64 or ram_end%ALIGN:raise ValueError('explicit aligned RAM end ABI')
 capacity=max(0,ram_end-base);plan['allocation_abi']['capacity']=capacity
 cursor=base
 for name in order:
  if name=='BootArgs'and not runtime_inventory_complete:
   stop('NEED_RUNTIME_INPUT','BOOT_BLOBS inventory',kind='runtime_inventory',source='load_macos_sptm:2128..2137');break
  if name not in parts:
   stop('NEED_RUNTIME_INPUT',name,kind='runtime_blob',source='load_macos_sptm:2153 runtime chosen/memory-map');break
  descriptor=parts[name];n=descriptor['length'];allocation=f['align'](n)
  if cursor>ram_end or allocation>ram_end-cursor:
   stop('NEED_CAPACITY',name,kind='capacity',offset=cursor-base,length=n,allocation=allocation,
        available=max(0,ram_end-cursor),required_ram_end=cursor+allocation);break
  row=dict(name=name,base=cursor,length=n,allocation=allocation,descriptor=copy.deepcopy(descriptor))
  plan['rows'].append(row);plan['memory_map'][name]=(cursor,n);cursor+=allocation;plan['used']=cursor-base
 else:plan.update(status='COMPLETE_SOURCE_ORDER',complete=True,next_required_input=None,frontier=None)
 mm=plan['memory_map'];late=dict(slide=(heap_top,GAP),TXM_entry=(images['TXM']['entry'],0),TXM_virt=(0,0),
  BootKC_entry=(images['BootKC']['entry'],0),BootKC_virt=(0,0))
 if cl4 is not False:late.update(CL4_entry=(0,0),CL4_virt=(0,0),CL4_dummypage=(0,0))
 if all('SPTM-'+n in mm for n in('ro','rx','rw','le')):late['SPTM-rm']=(mm['SPTM-ro'][0],sum(mm['SPTM-'+n][1]for n in('ro','rx','rw','le')))
 if plan['complete']:mm.update(late);plan['published_late_fields']=True
 else:plan['computed_unpublished']=late
 return plan
