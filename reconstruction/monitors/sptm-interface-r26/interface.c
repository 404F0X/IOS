#include "../sptm-owner-r25/owner-a2.c"
uint64_t initialize(unsigned char*m,unsigned domain){
 if(domain!=0)return 0;
 for(unsigned i=0;i<3;i++){uint64_t slot=B+0x594f0+i*24;if(r(m,slot,8))return 0;w(m,slot,B+0x8efc8,8);w(m,slot+8,UINT64_C(2)<<i,8);}
 return B+0x7511c;
}
uint64_t route(unsigned char*m,uint64_t cpu,uint64_t request,ArchEvent*events){
 unsigned state=r(m,cpu+0x438,1);if(state>=17)return B+0x8eaa4;
 uint64_t row=B+0x59af8+state*0x180+2*32;
 uint64_t flags=r(m,row+24,8),domain=r(m,row+16,1),action=r(m,row+8,8),next=r(m,row,1);
 if(action!=B+0x6021c||flags!=1)return 0;
 w(m,cpu+0x410,domain,1);
 if(request&UINT64_C(0xfc000000000000))return B+0x8eb08;
 if(request&UINT64_C(0xf000000000))return B+0x8eb6c;
 unsigned group=(request>>48)&255,interface=(request>>32)&255;
 uint64_t base=(group==1||group==2)?r(m,B+0x59af0,8):B+0x594f0;
 uint64_t slot=base+group*0x180+interface*24;
 if(!((r(m,slot+8,8)>>domain)&1))return B+0x8ebd0;
 if(r(m,slot,8)!=B+0x8efc8)return B+0x8ec20;
 w(m,cpu+0x438,next,1);
 if(request&0xe0)return B+0x8f0d8;
 if(interface!=1)return 0;
 uint64_t target=r(m,B+0x5b930+(request&255)*8,8);
 if(!target)return B+0x8f110;
 if(target!=B+0x8f7a8)return 0;
 uint64_t x[31]={0},sp=B+0xc6000;for(unsigned i=0;i<8;i++)x[i]=r(m,cpu+0x448+i*8,8);
 uint64_t pa=x[0],oldpte=r(m,B+0xbc000,8);
 if(owner_prefix(m,x,&sp)!=B+0x8f840)return 0;
 if(owner_cpu_context(m,x,cpu)!=B+0x8f88c)return 0;
 if(owner_empty_callbacks(m,x,sp)!=B+0x8f9e4)return 0;
 uint64_t result=owner_complete(m,pa,x[1],x[2],x[21]&255,events);if(result==UINT64_MAX)return 0;
 uint64_t mapped=0;for(unsigned i=0;i<r(m,B+0xa5a58,4);i++){uint64_t e=B+0xa5a60+i*24,s=r(m,e,8);if(pa>=s&&pa<s+(r(m,e+16,4)<<14)){mapped=r(m,e+8,8)+pa-s;break;}}
 x[0]=result;x[1]=mapped;x[2]=1;x[3]=((((oldpte>>2)&7)-5)&~UINT64_C(2))?5:1;
 for(unsigned i=0;i<8;i++)w(m,cpu+0x448+i*8,x[i],8);
 return B+0x6026c;
}
