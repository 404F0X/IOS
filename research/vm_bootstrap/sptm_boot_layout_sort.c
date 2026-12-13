/* Region merge and genuine authenticated qsort use the same live frame. */
#include "sptm_boot_layout_sort.h"
#include "sptm_boot_layout_regions.h"
#include "sptm_qsort_large.h"
#include <string.h>
int vm_sptm_boot_layout_sort_state_at_reference(const mapper_bus*b,
 mapper_word base,mapper_word entry,const sptm_boot_allocate_state*input,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,
 sptm_boot_layout_sort_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));
 sptm_boot_layout_regions_result child;sptm_boot_allocate_state state;
 vm_sptm_boot_layout_regions_state_at_reference(b,base,entry,input,profile,
  invoke,opaque,&child,&state);
 r->value=child.value;r->stop=child.stop;r->missing=child.missing;
 r->width=child.width;r->reads=child.reads;r->writes=child.writes;
 r->actions=child.actions;r->rows=child.rows;r->pending=child.pending;
 r->status=child.status;if(out)*out=state;
 if(child.status!=4||child.stop!=base+0x6d014||
    child.pending.pc!=base+0x886a8||child.pending.target!=base+0x6d014||
    child.pending.return_pc!=base+0x89098)return(int)r->status;
 sptm_qsort_state in,qstate;sptm_qsort_result sorted;
 memcpy(in.x,state.x,sizeof(in.x));in.known_mask=state.known_mask;
 in.sp=state.sp;in.nzcv=state.nzcv;in.sp_known=state.sp_known;
 in.nzcv_known=state.nzcv_known;
 vm_sptm_qsort_large_state_at_reference(b,base,base+0x6d014,&in,base+0x89098,
  profile,invoke,opaque,&sorted,&qstate);
 r->value=sorted.value;r->stop=sorted.stop;r->missing=sorted.missing;
 r->width=sorted.width;r->reads+=sorted.reads;r->writes+=sorted.writes;
 r->actions+=sorted.actions;r->pending=sorted.pending;r->status=sorted.status;
 r->comparisons=sorted.comparisons;r->swaps=sorted.swaps;
 r->sort_calls=sorted.sort_calls;
 if(!sorted.status&&(!sorted.returned||sorted.stop!=base+0x89098))r->status=4;
 if(out){memcpy(out->x,qstate.x,sizeof(out->x));out->known_mask=qstate.known_mask;
  out->sp=qstate.sp;out->nzcv=qstate.nzcv;out->sp_known=qstate.sp_known;
  out->nzcv_known=qstate.nzcv_known;}
 return(int)r->status;
}
