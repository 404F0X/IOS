"""Read-only census of target MDSCR accessors and their unresolved sources.

This inspects executable target bytes. It runs no guest instructions and
does not create or alter any CPU register, save slot, world or checkpoint.
"""
import argparse,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from research.txm_sptm_panic.panic_target import B,images,image_read
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

FLOW={
 0x60090:('save','incoming active MDSCR -> CPU+968 at60094'),
 0x6009c:('constant_after_save','0x1000, after mandatory incoming MDSCR read60090/save60094'),
 0x6097c:('restore','CPU+968, loaded60978; CPU pointer fromTPIDR_GL2 at60948'),
 0x60b14:('pending_save','incoming active MDSCR -> CPU+968 at60b18; current strict boundary'),
 0x60b20:('constant_after_save','0x1000, after pending incoming MDSCR read60b14/save60b18'),
 0x610d8:('restore','CPU+968, loaded610d4; CPU pointer fromTPIDR_GL2 at610c0'),
 0x619dc:('restore','CPU+968, loaded619d8; CPU pointer fromTPIDR_GL2 at619c4'),
 0x61ddc:('restore','CPU+968, loaded61dd8; CPU pointer fromTPIDR_GL2 at61d94'),
 0x6b77c:('early_read_modify_write','incoming MDSCR, OR0x1000 at6b780, write6b784'),
 0x6b784:('early_read_modify_write','incoming_MDSCR | 0x1000; unknown incoming bits retained'),
 0x8f26c:('context_save','incoming MDSCR -> context+7f0 at8f270'),
 0x8f6c8:('context_save','incoming MDSCR -> context+5c0 at8f6cc'),
 0x8f6dc:('context_restore','(context+7f0) & ~0xa000; source stored from incoming MDSCR at8f270'),
 0x8f790:('context_restore','(context+5c0) & ~0xa000; source stored from incoming MDSCR at8f6cc'),
}

def inventory(artifact_root):
    source=images(artifact_root);decoder=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    result=[]
    for raw,parsed in source:
        rows=[];extents=[]
        for segment in parsed['segments']:
            if not segment['initprot']&4:continue
            low=int(segment['vmaddr'],16);data=raw[segment['fileoff']:segment['fileoff']+segment['filesize']]
            extents.append(dict(address=hex(low),length=len(data),segment=segment['name']))
            for index,(word,)in enumerate(struct.iter_unpack('<I',data[:len(data)//4*4])):
                if word&~31 not in(0xd5300240,0xd5100240):continue
                pc=low+4*index;near=image_read(source,pc-28,64)
                kind,dependency=FLOW.get(pc-B,('unclassified','new accessor requires dataflow analysis'))
                rows.append(dict(pc=hex(pc),word=hex(word),direction='read'if word&(1<<21)else'write',
                    register=f'x{word&31}',classification=kind,source=dependency,
                    nearby_words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in decoder.disasm(near,pc-28)]))
        result.append(dict(uuid=parsed['uuid'][0],executable_extents=extents,accessors=rows,
            read_count=sum(r['direction']=='read'for r in rows),write_count=sum(r['direction']=='write'for r in rows)))
    return dict(status='STATIC_SOURCE_DEPENDENCY_BOUNDARY',images=result,new_target_instructions=0,
        current_checkpoint='P/runs/txm-exception-entry-startup-pre-txm-20261210/continued.json',
        pending_pc=hex(B+0x60b14),pending_register='mdscr_el1',pending_destination='same CPU+0x968 via60b18',
        next_missing_after_actual_MDSCR_source=hex(B+0x60b34),
        required='same CPU, active domain MDSCR register source before the pending save',
        GENTER_source='fixed m1n1 hv_sprr.c:113-115,1336-1387; currently already guarded, sharedmmu_el20, no MDSCR producer',
        register_or_RAM_values_installed=False,old23_instruction_prefix_reexecuted=False)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-root',type=Path,required=True);parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args();result=inventory(args.artifact_root)
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/'source-dependencies.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],images=[dict(uuid=r['uuid'],reads=r['read_count'],writes=r['write_count'])for r in result['images']],new_target_instructions=0)))
