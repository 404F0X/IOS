/* Independent selected lifecycle models. Allocation addresses and PAC tokens
 * are explicit software ABI inputs. Physical descriptor init is linked from
 * the existing source-shaped avd/device_memory_init.c unchanged. */
#include <stdint.h>
#include <string.h>
static void p16(uint8_t *p,unsigned o,uint16_t v) { memcpy(p+o,&v,2); }
static void p32(uint8_t *p,unsigned o,uint32_t v) { memcpy(p+o,&v,4); }
static void p64(uint8_t *p,unsigned o,uint64_t v) { memcpy(p+o,&v,8); }

void ane_resource_metadata(uint8_t p[40],uint64_t vptr,uint64_t expansion,
    uint64_t super,uint64_t name,uint32_t size,uint32_t instances)
{
    memset(p,0,40);p64(p,0,vptr);p64(p,8,expansion);p64(p,16,super);
    p64(p,24,name);p32(p,32,size);p32(p,36,instances);
}
/* Complete a16909c listener init after successful OSObject::init and fresh
 * IOLockAlloc/thread_call_allocate_with_priority. */
void ane_resource_listener(uint8_t p[56],uint64_t vptr,uint64_t self,
    uint64_t mutex,uint64_t thread_call)
{
    memset(p,0,56);p64(p,0,vptr);p32(p,8,1);p64(p,16,mutex);
    p64(p,32,self+24);p64(p,40,thread_call);
}
void ane_resource_thread_call(uint8_t p[128],uint64_t callback,uint64_t owner,
    uint16_t priority)
{
    memset(p,0,128);p16(p,64,(uint16_t)(priority+1));p16(p,66,0x201);
    p32(p,68,1);p64(p,88,callback);p64(p,96,owner);
}
void ane_resource_mutex(uint8_t p[16],uint32_t group)
{
    memset(p,0,16);p32(p,0,0x22000000);p32(p,4,group);
}
void ane_resource_array(uint8_t p[40],uint64_t vptr,uint64_t signed_storage,
    uint32_t count,uint32_t capacity,uint32_t refs,uint32_t updates)
{
    memset(p,0,40);p64(p,0,vptr);p32(p,8,refs);p32(p,12,updates);
    p32(p,20,count);p32(p,24,capacity);p32(p,28,capacity);
    p64(p,32,signed_storage);
}
void ane_resource_descriptor_construct(uint8_t p[176],uint64_t vptr)
{
    memset(p,0,176);p64(p,0,vptr);p32(p,8,1);
}
void ane_resource_start_error_driver(uint8_t *out,const uint8_t *in,
    unsigned size,uint64_t listener)
{
    memcpy(out,in,size);p64(out,0x3b08,listener);
}
