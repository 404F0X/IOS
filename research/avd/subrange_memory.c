/* Fresh/postallocation specialization of public IOSubMemoryDescriptor.cpp
 * initSubRange and complete getPhysicalSegment semantics. Parent physical
 * reads use the existing IOGeneralMemoryDescriptor implementation callback.
 * The finite retain ABI below is checked against the target's actual CASAL.
 */
#include <stdint.h>
#include <string.h>
typedef uint64_t (*parent_reader)(void *,uint64_t,uint64_t,uint32_t,uint64_t *);
static uint32_t r32(const uint8_t*p){uint32_t v;memcpy(&v,p,4);return v;}
static uint64_t r64(const uint8_t*p){uint64_t v;memcpy(&v,p,8);return v;}
static void w32(uint8_t*p,uint32_t v){memcpy(p,&v,4);}
static void w64(uint8_t*p,uint64_t v){memcpy(p,&v,8);}

int subrange_init_fresh(uint8_t child[0x70],uint8_t parent[0xb0],
    uint64_t parent_id,uint64_t offset,uint64_t length,uint32_t direction)
{
    if(r64(child+0x60))return -1; /* finite fresh-object ABI, no old release */
    if(parent_id && offset+length>r64(parent+0x50))return 0;
    /* Fresh super::init succeeds, as the target's selected inlined path. */
    uint32_t tag=0;
    if(parent_id){
        uint32_t refs=r32(parent+8);
        if((refs&0xffff)>=0xfffe)return -1; /* finite normal-live-retain ABI */
        w32(parent+8,refs+1);
        tag=r32(parent+0x58);
    }
    w32(child+0x58,tag);
    w64(child+0x60,parent_id);
    w64(child+0x68,offset);
    w64(child+0x50,length);
    w32(child+0x20,direction|0x100000);
    return 1;
}

uint64_t subrange_segment(const uint8_t child[0x70],uint64_t offset,
    uint64_t *length,uint32_t options,parent_reader read_parent,void *context)
{
    uint64_t address,actual_length;
    if(length)*length=0;
    if(offset>=r64(child+0x50))return 0;
    address=read_parent(context,r64(child+0x60),offset+r64(child+0x68),
        options,&actual_length);
    if(address && length){
        uint64_t remaining=r64(child+0x50)-offset;
        *length=remaining<actual_length?remaining:actual_length;
    }
    return address;
}
