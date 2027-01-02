/* Readable semantics of a76d32c..a76d3bc (container geometry publication).
 * This model owns only the projected output fields, not allocation/locks or
 * disk availability. All input numbers come from the explicit request and
 * target-generated NXSB header in the saved new-path result.
 */
#include <stdint.h>
#include <string.h>
struct geometry {
 uint64_t raw_header, device, parent;
 uint32_t request_unit, units_per_fs_block, pages4k_per_fs_block;
 uint8_t log2_pages4k_per_fs_block, flags[6];
};
int apfs_container_geometry(uint32_t disk_blocksize,uint32_t request_unit,
 const uint32_t request_flags[6],uint64_t header,uint64_t device,
 uint64_t parent,struct geometry *out) {
 memset(out,0,sizeof(*out));
 out->request_unit=request_unit;
 out->units_per_fs_block=request_unit?disk_blocksize/request_unit:0;
 out->pages4k_per_fs_block=disk_blocksize>>12;
 uint64_t pages=out->pages4k_per_fs_block;
 unsigned shift=0;
 if(!pages)shift=64;
 else while(!(pages&1)){++shift;pages>>=1;}
 out->log2_pages4k_per_fs_block=shift;
 out->raw_header=header;out->device=device;out->parent=parent;
 for(unsigned j=0;j<6;j++)out->flags[j]=request_flags[j]!=0;
 return 0;
}
