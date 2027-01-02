/* Public IORegistryEntry/IOService init and fresh detached lock/dictionary
 * model. All addresses are ABI arguments; no object fields come from a
 * completed target result. PAC values are independently authenticated by
 * the caller and supplied for the target-created dictionary classes. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
static void put(unsigned char*p,unsigned off,unsigned n,U value){
 for(unsigned j=0;j<n;j++)p[off+j]=(unsigned char)(value>>(8*j));
}
static void dict(unsigned char*p,U storage,U vptr){
 memset(p,0,40);put(p,0,8,vptr);put(p,8,4,1);
 put(p,0x18,4,4);put(p,0x1c,4,4);put(p,0x20,8,storage);
}
int driver_registry_model(unsigned char*driver,const unsigned char*before,
 unsigned char*exp,unsigned char*lock,unsigned char*property,
 unsigned char*registry,unsigned char*service,unsigned char*group,
 const U*a,U property_vptr,U registry_vptr){
 /* a: expansion,lock,property,registry,service,group and independently
  * signed property/registry data pointers (PACDA, diversity a486). */
 memcpy(driver,before,0xe380);
 put(driver,0x10,8,a[0]);put(driver,0x18,8,a[3]);
 put(driver,0x20,8,a[2]);put(driver,0x28,8,a[4]);
 memset(exp,0,32);put(exp,0,8,a[1]);
 memset(group,0,0x58);put(group,0,4,1);put(group,4,4,1);
 put(group,0x10,4,2);memcpy(group+0x18,"IOKit",6);
 memset(lock,0,40);put(lock,0,4,0x22000000);put(lock,4,4,1);put(lock,0x10,8,a[5]);
 dict(property,a[6],property_vptr);dict(registry,a[7],registry_vptr);
 memset(service,0,64);put(service,8,4,0x22000000);put(service,12,4,1);
 return 1;
}
