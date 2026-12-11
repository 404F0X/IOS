/* Independent insertion sort and fixed-size iterator for the explicit five
 * distinct size classes; non-distinct classes require string comparisons. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int sep_zones_sort(Environment*e,unsigned mode,U count,U skip,U*out){
 U buffer,a,b,pa,pb,sa,sb,value,signature=0,name=0,previous=UINT64_MAX;
 if(mode==0){
  ST(872f0f0,K(ac14b20),8,count);LD(872f0f8,K(ac14b10),8,buffer);
  for(U p=buffer+8;p<buffer+8*count;p+=8){
   for(U q=p;q>buffer;q-=8){
    LD(872db58,q-8,8,pa);LD(872db5c,q,8,pb);
    LD(872db60,pa+0x2c,4,sa);LD(872db68,pb+0x2c,4,sb);
    if((sa>>24)==(sb>>24))return -2;
    if((int32_t)((sa&0xffffff)-(sb&0xffffff))<1)break;
    LD(84e5980,q,8,a);LD(84e5984,q-8,8,b);
    ST(84e5988,q,8,b);ST(84e598c,q-8,8,a);
   }
  }
  return 1;
 }
 if(mode==1){
  U position=skip;
  for(U i=0;i<count;i++){
   LD(872dca4,K(ac14b10),8,buffer);LD(872dca8,buffer+8*i,8,a);
   LD(872dcb0,a+0x2c,4,sa);LD(872dcb8,a+0x20,8,signature);LD(872dcbc,a+0x10,8,name);
   value=sa>>24;
   if(value==previous)return -2;
   if(previous!=UINT64_MAX){
    ST(872dd0c,K(ac14b28)+previous*2,2,1);ST(872dd1c,K(ac14b62)+previous*2,2,0);
   }
   ST(872dd20,position,2,i);position+=2;previous=value;
  }
  ST(872dda4,K(ac14b28)+previous*2,2,1);ST(872ddb4,K(ac14b62)+previous*2,2,0);
  ST(872ddb8,position,2,count);*out=position+2;
  (void)signature;(void)name;return 1;
 }
 if(mode==2){LD(872e06c,K(ab4d000),8,value);return -2;}
 return -3;
}
