#include <stdint.h>
#include <string.h>
#define B UINT64_C(0xfffffff027000000)
static uint64_t r(unsigned char*m,uint64_t a,unsigned n){uint64_t v=0;memcpy(&v,m+a-B,n);return v;}
static void w(unsigned char*m,uint64_t a,uint64_t v,unsigned n){memcpy(m+a-B,&v,n);}
/* Bounded handler prefix: all 31 registers and stack are explicit state.
 * Return is a model suspension PC, never a firmware result. */
uint64_t owner_prefix(unsigned char*m,uint64_t*x,uint64_t*sp){
 uint64_t pa=x[0],low=r(m,B+0x5bb40,8),high=r(m,B+0x5bb48,8);
 if((pa&0x3fff)||pa<low||pa>=high||(x[2]&255)>=0x37)return 0;
 *sp-=0xc0;unsigned pairs[]={26,24,22,20,29};unsigned offs[]={0x70,0x80,0x90,0xa0,0xb0};
 for(unsigned i=0;i<5;i++){w(m,*sp+offs[i],x[pairs[i]],8);w(m,*sp+offs[i]+8,x[pairs[i]+1],8);}
 x[29]=*sp+0xb0;x[20]=pa;x[25]=B+0x5b000;x[21]=x[2];x[24]=x[2]&255;x[22]=x[3];x[23]=x[1];
 /* Dense branch of actual frame resolver 8c08c, with architectural saves. */
 uint64_t frame=r(m,B+0x594e0,8)+(uint32_t)((pa-low)>>14)*16;
 w(m,*sp-0x10,x[29],8);w(m,*sp-8,B+0x8f810,8);
 x[8]=(pa-low)>>14;x[9]=r(m,B+0x594e0,8);x[10]=high;x[0]=frame;x[30]=B+0x8f810;
 x[19]=frame;x[8]=r(m,frame,2);x[9]=1;
 if(x[8])return B+0x8fc88;
 w(m,frame,1,2);x[8]=r(m,frame+2,1);x[26]=B+0x5bb50;
 if(!x[23])return B+0x8fad8;
 x[9]=(int64_t)(int32_t)x[8]*0x38;
 return B+0x8f840; /* typed CPU-base read required */
}

/* Continue only when the caller supplies the CPU base required by actual MRS.
 * This is explicit input, not a fabricated privileged instruction result. */
uint64_t owner_cpu_context(unsigned char*m,uint64_t*x,uint64_t cpu){
 x[10]=cpu;x[10]=r(m,cpu+0x410,1);x[9]=r(m,x[26]+x[9],1);
 if(x[10]!=x[9])return B+0x8fd88;
 x[9]=r(m,x[19]+2,1);
 if((uint32_t)x[9]!=(uint32_t)x[23])return B+0x8fae4;
 x[9]=x[26]+(int64_t)(int32_t)x[8]*0x38;
 x[9]=r(m,x[9]+0x10,8);x[9]>>=x[24]&63;
 if(!(x[9]&1))return B+0x8fce8;
 x[9]=0x38;x[23]=x[26]+(int64_t)(int32_t)x[8]*0x38;
 x[8]=r(m,x[23]+0x30,8);x[1]=x[21]&255;x[0]=x[19];x[17]=0xd507;
 return B+0x8f88c; /* Real BLRAA, key/discriminator authentication not modeled. */
}
/* Validated empty callback continuation: caller must authenticate source/raw/key/
 * discriminator before entry. No hardware PAC assertion is made here. */
uint64_t owner_empty_callbacks(unsigned char*m,uint64_t*x,uint64_t sp){
 uint64_t row=x[23],flags=r(m,row+0x20,2);
 x[30]=B+0x8f890;x[8]=flags;
 for(unsigned i=4;i<=14;i++)if(!(flags&(UINT64_C(1)<<i)))w(m,x[19]+i,0,1);
 w(m,x[19]+15,0,1);
 x[23]=x[26]+(int64_t)(int32_t)x[24]*0x38;
 x[8]=r(m,x[23]+0x28,8);w(m,sp+0x68,0,2);
 x[1]=x[21]&255;x[3]=sp+0x68;x[0]=x[19];x[2]=x[22];x[17]=0xe833;
 /* New callback is also BTI/RET; actual return address remains architectural. */
 x[30]=B+0x8f9c4;x[1]=r(m,x[23]+7,1);x[2]=r(m,sp+0x68,1);x[8]=r(m,sp+0x69,1);
 x[9]=0x43;x[10]=3;x[3]=x[8]?0x43:3;x[0]=x[20];
 return B+0x8f9e4; /* actual BL 86990, no walk/result stub */
}
/* 86990 metadata operation for the explicit direct-map/final-level-3 table
 * domain. Stop before architectural DSB ISHST; owner kind remains old. */
uint64_t owner_metadata(unsigned char*m,uint64_t physical,uint64_t attr,uint64_t share){
 uint64_t start=r(m,B+0x5bb40,8),frames=r(m,B+0x594e0,8);
 uint64_t root=r(m,B+0x5bb30,8),rootframe=frames+((root-start)>>14)*16;
 uint64_t cfg=r(m,B+0x5c758+r(m,rootframe+10,1)*8,8);
 if(r(m,cfg+0x38,1)!=3)return 0;
 uint64_t map=0;unsigned count=r(m,B+0xa5a58,4);
 for(unsigned i=0;i<count;i++){uint64_t e=B+0xa5a60+i*24,lo=r(m,e,8),n=r(m,e+16,4)<<14;if(root>=lo&&root<lo+n){map=r(m,e+8,8)+root-lo;break;}}
 if(!map)return 0;
 uint64_t def=r(m,cfg,8)+3*0x38;
 uint64_t slot=map+(uint32_t)((physical&r(m,def+0x18,8))>>(r(m,def+0x10,8)&63))*8;
 uint64_t old=r(m,slot,8),value=old;
 if((old&3)!=3)value=(physical&UINT64_C(0xfffffffff000))|0x603;
 if(attr==255)value=0;
 else {if(attr>=16||share>=8)return 0;value&=UINT64_C(0xff9fffffffffff3f);value|=((attr<<4)&0xc0)|((attr&3)<<53);if((value&3)==3)value=(value&~UINT64_C(0x1c))|(share<<2);}
 w(m,slot,value,8);return B+0x86b38;
}
typedef struct {uint64_t pc,opcode,operand;} ArchEvent;
/* Architectural event ledger only: records ordering/request, never cache effects. */
uint64_t owner_complete(unsigned char*m,uint64_t physical,uint64_t attr,uint64_t share,uint64_t newkind,ArchEvent*events){
 if(owner_metadata(m,physical,attr,share)!=B+0x86b38||newkind!=0x30)return UINT64_MAX;
 uint64_t start=r(m,B+0x5bb40,8),root=r(m,B+0x5bb30,8);
 uint64_t frames=r(m,B+0x594e0,8),f=frames+((root-start)>>14)*16;
 uint64_t cfg=r(m,B+0x5c758+r(m,f+10,1)*8,8);
 if(r(m,f+2,1)!=0x11||r(m,cfg+0x48,8)!=0x4000)return UINT64_MAX;
 uint64_t mapped=0;for(unsigned i=0;i<r(m,B+0xa5a58,4);i++){uint64_t e=B+0xa5a60+i*24,s=r(m,e,8);if(physical>=s&&physical<s+(r(m,e+16,4)<<14)){mapped=r(m,e+8,8)+physical-s;break;}}
 if(!mapped)return UINT64_MAX;
 uint64_t operand=(r(m,f+4,2)<<48)|((mapped>>12)&UINT64_C(0xfffffffffff));
 events[0]=(ArchEvent){B+0x86b38,0xd5033a9f,0};
 events[1]=(ArchEvent){B+0x86eb0,0xd50893a9,operand};
 events[2]=(ArchEvent){B+0x86b5c,0xd5033a3f,0};
 events[3]=(ArchEvent){B+0x86c0c,0xd5033fdf,0};
 uint64_t frame=frames+((physical-start)>>14)*16;
 w(m,frame+2,newkind,1);w(m,frame,0,2);
 return 0; /* actual86990 software return, preserved through handler */
}
