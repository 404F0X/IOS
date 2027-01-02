/* Reuse the existing independent readable constructor and registry model;
 * new inputs belong to the initialized H11 Bus, never an older provider. */
#include "driver_initialization.c"
#include "driver_registry.c"
#include <stdio.h>

uint64_t ane_start_guard(uint64_t early_random){
 return early_random & UINT64_C(0xffffffffffff00ff);
}

uint32_t ane_start_mutex_count(uint32_t before){return before+2;}

void ane_start_driver(unsigned char*out,const unsigned char*before,U provider){
 memcpy(out,before,0xe380);put(out,0x1f0,8,provider);
}

int ane_start_path(char*out,unsigned size,unsigned index){
 return snprintf(out,size,"/arm-io/ane%u",index);
}
