/* Target 10063.142.1~1 offsets, not host/public ABI casts. */
#ifndef VM_UPL_ACQUISITION_LAYOUT_H
#define VM_UPL_ACQUISITION_LAYOUT_H
#include <stdint.h>
#include <stddef.h>
struct target_vm_map_acquisition {
 uint8_t prefix[8]; uint32_t rwlock; uint8_t reserved_c[0x28];
 uint16_t page_shift; uint8_t reserved_36[2]; uint64_t tree_root;
 uint8_t reserved_40[0x30]; uint32_t references;
};
struct target_vm_entry_acquisition {
 uint64_t links[2],start,end,tree_left,tree_right;
 uint8_t reserved_30[8]; uint64_t packed_object,offset_and_alias;
 uint32_t flags;
};
struct target_upl_acquisition {
 uint32_t mutex_type,mutex_group; uint64_t mutex_owner;
 uint32_t references,external_references,flags,reserved_1c;
 uint64_t object_offset; uint32_t size,mapped_size;
 uint64_t secondary_mapping,map_object,vector_upl,associated_upl,io_context;
 uint32_t highest_page,reserved_5c; uint8_t reserved_60[0x28];
 uint64_t lite_bitmap; uint32_t page_number,page_info_flags;
};
_Static_assert(offsetof(struct target_vm_map_acquisition,page_shift)==0x34,"map page shift");
_Static_assert(offsetof(struct target_vm_map_acquisition,tree_root)==0x38,"map tree");
_Static_assert(offsetof(struct target_vm_entry_acquisition,packed_object)==0x38,"compressed object");
_Static_assert(offsetof(struct target_upl_acquisition,map_object)==0x38,"UPL map object");
_Static_assert(offsetof(struct target_upl_acquisition,io_context)==0x50,"UPL I/O context");
_Static_assert(offsetof(struct target_upl_acquisition,lite_bitmap)==0x88,"UPL bitmap");
_Static_assert(sizeof(struct target_upl_acquisition)==0x98,"one-page internal UPL");
#endif
