/* Independent synchronous-store DSB gate and first following source read. */
#include <stdint.h>
#include <string.h>
typedef struct{uint32_t status,completed_stores,retired;uint64_t barrier_sequence,next_pc;}Result;
void request_finish_prefix(uint64_t entry,uint64_t prior_sequence,
                           const uint64_t*completed,unsigned count,
                           int synchronous,unsigned pending,unsigned unresolved,
                           int metadata_base_present,Result*r){
    memset(r,0,sizeof*r);r->next_pc=entry;
    if(!synchronous||pending||unresolved){r->status=1;return;}
    for(unsigned i=0;i<count;i++)if(!completed[i]||completed[i]>prior_sequence){r->status=1;return;}
    r->completed_stores=count;r->barrier_sequence=prior_sequence+1;
    /* DSB completes actual prior store calls; the following NOP has no state. */
    r->retired=2;r->next_pc=entry+8;
    r->status=metadata_base_present?3:2; /*2 actual first missing physical metadata base*/
}
