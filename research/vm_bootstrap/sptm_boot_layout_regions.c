/* Actual89094 BL88618 on the active88770 frame. */
#include "sptm_boot_layout_regions.h"
#include "sptm_boot_regions.h"
#include <string.h>
int vm_sptm_boot_layout_regions_state_at_reference(const mapper_bus*b,
 mapper_word base,mapper_word entry,const sptm_boot_allocate_state*input,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,
 sptm_boot_layout_regions_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));
 if(entry!=base+0x89094||!input||!input->sp_known||profile!=8){
  r->status=4;r->stop=entry;r->missing=entry;return 4;
 }
 mapper_word x[31];memcpy(x,input->x,sizeof(x));x[30]=base+0x89098;
 sptm_boot_regions_result child;sptm_boot_regions_state state;
 vm_sptm_boot_regions_state_at_reference(b,base,base+0x88618,x,
  input->known_mask|(UINT64_C(1)<<30),input->sp,base+0x89098,profile,
  invoke,opaque,&child,&state);
 r->value=child.value;r->stop=child.stop;r->missing=child.missing;
 r->width=child.width;r->reads=child.reads;r->writes=child.writes;
 r->actions=child.actions;r->rows=child.rows;r->pending=child.pending;
 r->status=child.status;
 if(!child.status&&(!child.returned||child.stop!=base+0x89098))r->status=4;
 if(out){memcpy(out->x,state.x,sizeof(out->x));out->known_mask=state.known_mask;
  out->sp=state.sp;out->nzcv=state.nzcv;out->sp_known=state.sp_known;
  out->nzcv_known=state.nzcv_known;}
 return(int)r->status;
}
