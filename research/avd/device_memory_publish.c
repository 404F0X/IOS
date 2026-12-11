/* Readable selected OSArray.cpp / OSObject.cpp public-source behavior.
 * Pinned xnu-10063.141.1: initWithCapacity(1), ensureCapacity(1),
 * setObject(count,child), taggedRetain(OSCollection), caller release().
 * Source: ../recovered-artifacts/sources/xnu-xnu-10063.141.1/libkern/c++/
 * Fresh allocation and zero-buffer function are explicit experiment ABIs.
 */
#include <stdint.h>
#include <string.h>
static void w32(uint8_t *p, unsigned o, uint32_t v){memcpy(p+o,&v,4);}
static void w64(uint8_t *p, unsigned o, uint64_t v){memcpy(p+o,&v,8);}
int array_model(uint8_t object[40],uint64_t vptr,uint64_t storage_pointer,
                uint8_t slot[8],uint32_t *child_ref)
{
    uint32_t count=0,capacity=1,increment=1,stamp=0;
    memset(object,0,40);memset(slot,0,8);
    w64(object,0,vptr);w32(object,8,1);
    /* OSCollection::init and OSArray::initWithCapacity. */
    w32(object,12,0);w32(object,20,count);w32(object,24,capacity);
    w32(object,28,increment);w64(object,32,storage_pointer);
    if(1>capacity)return 0; /* real ensureCapacity no-growth branch */
    if(count+1>capacity)return 0;
    ++stamp;w64(slot,0,UINT64_C(0x5b0000));
    *child_ref+=UINT32_C(0x10001); /* OSCollection bucket + total retain */
    ++count;
    --*child_ref; /* caller's untagged release */
    w32(object,12,stamp);w32(object,20,count);
    return 1;
}
