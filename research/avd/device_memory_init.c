/* Source-shaped physical/count-one specialization of
 * xnu-10063.141.1/iokit/Kernel/IOMemoryDescriptor.cpp:1978..2348.
 *
 * Explicit component ABI: a new zero-allocated, constructor-body-initialized
 * IOGeneralMemoryDescriptor; one physical IOAddressRange; offset=0, task=NULL,
 * options=0x820, mapper=NULL. This models the complete selected init path.
 * Return -1 means outside this finite ABI, 0/1 are the source method result.
 * Target offsets are bound separately by original A64 stores in the harness.
 */
#include <stdint.h>
#include <string.h>
#include <limits.h>

static uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v,p,4); return v; }
static uint64_t u64(const uint8_t *p) { uint64_t v; memcpy(&v,p,8); return v; }
static void w16(uint8_t *p,uint16_t v) { memcpy(p,&v,2); }
static void w32(uint8_t *p,uint32_t v) { memcpy(p,&v,4); }
static void w64(uint8_t *p,uint64_t v) { memcpy(p,&v,8); }

int avd_init_physical_one(uint8_t object[0xb0], uint64_t self,
    const uint8_t range[16], uint32_t count, uint32_t offset,
    uint64_t task, uint32_t options, uint64_t mapper)
{
    enum { Physical=0x20, MapperNone=0x800, AsReference=0x100,
        PreparedReadOnly=0x8000 };
    const uint64_t page_mask=0x3fff;
    uint32_t type=options&0xf0;
    if (count!=1 || offset || task || mapper || options!=0x820 ||
        type!=Physical || object[0x8c]) return -1;

    /* Fresh allocation: super::init() returns true; no retargeting cleanup. */
    object[0x8c]=1;
    if (options&MapperNone) mapper=0;
    (void)mapper;
    options &= ~PreparedReadOnly;
    w32(object+0x20,options);              /* _flags */
    w64(object+0x70,task);                 /* _task */
    w16(object+0x34,0);                    /* _dmaReferences */
    w32(object+0xa0,0);                    /* __iomd_reservedA */
    w32(object+0xa4,0);                    /* __iomd_reservedB */
    w32(object+0x9c,0);                    /* _highestPage */
    /* No ThreadSafe option and zero _prepareLock: no lock allocation/free. */
    if (u64(object+0xa8)) return -1;

    /* Physical range, count one: store it inline and mark AsReference. */
    w32(object+0x20,u32(object+0x20)|AsReference);
    w64(object+0x60,self+0x78);            /* _ranges = &_singleRange */
    memcpy(object+0x78,range,16);
    w32(object+0x68,count);                /* _rangesCount */

    /* Source getAddrLenForInd physical arm and full overflow/page loop. */
    uint64_t address=u64(object+0x78), length=u64(object+0x80);
    if (length>UINT64_MAX-address) return 0;
    uint64_t end=address+length;
    if (page_mask>UINT64_MAX-end) return 0;
    uint64_t rounded=end+page_mask;
    if ((rounded>>14)>UINT32_MAX) return 0;
    uint64_t pages=(rounded>>14)-(address>>14);
    if (pages>UINT32_MAX) return 0;
    uint64_t high_page=(address+length-1)>>14;
    if (high_page>u32(object+0x9c) && high_page<=UINT32_MAX)
        w32(object+0x9c,(uint32_t)high_page);

    w64(object+0x50,length);               /* _length */
    w32(object+0x98,(uint32_t)pages);       /* _pages */
    w32(object+0x88,u32(object+0x88)+1);    /* Physical descriptors are wired. */
    return 1;
}
