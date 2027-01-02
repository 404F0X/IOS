/* Independent source model, XNU10063.141.1 OSMetaClass.cpp:574-654,
 * 780-803 and OSArray.cpp:53-95. Explicit allocator/policy arguments. */
#include <stdint.h>
#include <string.h>
static void u32(unsigned char *p,unsigned o,uint32_t v) { memcpy(p+o,&v,4); }
static void u64(unsigned char *p,unsigned o,uint64_t v) { memcpy(p+o,&v,8); }

void array_metadata(unsigned char *meta,unsigned char *context,
    unsigned char *classes,unsigned char *expansion,const uint64_t *a,
    uint64_t signed_vptr)
{
    /* a={meta, classes, expansion, class_name, superclass}. */
    memset(meta,0,40);memset(context,0,32);
    memset(classes,0,80);memset(expansion,0,24);
    u64(context,0,a[3]);u32(context,12,10);u32(context,16,1);
    u64(context,24,a[1]);u64(classes,0,a[0]);
    u64(meta,0,signed_vptr);u64(meta,8,a[2]);u64(meta,16,a[4]);
    u64(meta,24,a[3]);u32(meta,32,40);
}
void array_capacity_one(unsigned char *array,uint64_t vptr,uint64_t data)
{
    memset(array,0,40);u64(array,0,vptr);u32(array,8,1);
    u32(array,24,1);u32(array,28,1);u64(array,32,data);
}
void array_driver(unsigned char *out,const unsigned char *in,unsigned size,
    uint64_t array)
{
    memcpy(out,in,size);u64(out,0x3500,array);
}
