/* Independent normal class-registration data model, without allocator/VM fakes. */
#include <stdint.h>
#include <string.h>
static void q(void *p,unsigned off,uint64_t v){memcpy((char *)p+off,&v,8);}
static void w(void *p,unsigned off,uint32_t v){memcpy((char *)p+off,&v,4);}
void class_registration(void *meta,void *context,void *classes,void *expansion,
    uint64_t metaptr,uint64_t name,uint64_t superclass,uint64_t contextptr,
    uint64_t classesptr,uint64_t expansionptr,uint64_t signed_base_vptr){
    (void)contextptr;
    memset(meta,0,40);memset(context,0,32);memset(classes,0,80);memset(expansion,0,24);
    q(meta,0,signed_base_vptr);q(meta,8,expansionptr);q(meta,16,superclass);
    q(meta,24,name);w(meta,32,0xe8);w(meta,36,0);
    q(context,0,name);w(context,8,0);w(context,12,10);w(context,16,1);
    q(context,24,classesptr);q(classes,0,metaptr);
}
