#ifndef TARGET_PAGEOUT_LAYOUT_H
#define TARGET_PAGEOUT_LAYOUT_H
#include <stdint.h>
#include <stddef.h>
struct target_vnop_pageout_args {
 uint64_t descriptor,vnode,upl;
 uint32_t upl_offset,padding_1c;
 uint64_t file_offset,size;
 uint32_t flags,padding_34;
 uint64_t context;
};
_Static_assert(sizeof(struct target_vnop_pageout_args)==0x40,"VNOP_PAGEOUT record size");
_Static_assert(offsetof(struct target_vnop_pageout_args,file_offset)==0x20,"file offset");
_Static_assert(offsetof(struct target_vnop_pageout_args,context)==0x38,"context");
#endif
