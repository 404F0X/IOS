/* The independent public-XNU-shaped zone15/17 allocator, kmem_suballoc,
 * vm_map_enter, kmem_init, and first-entry model. No successful pointer
 * or page inventory is supplied by this glue. bootstrap_readable.c is a
 * separate translation unit for the prerequisite Args/root/pmap branch. */
#include "readable.c"

int zone_submap_caller_reload(API *a,U k,U *parent){
 /* zone_submap_init 8732308/0c reads the actual kernel_map global. The
  * retained caller already registered the owner before this reload. */
 return rd(a,k+0x7ad2798,8,parent);
}
