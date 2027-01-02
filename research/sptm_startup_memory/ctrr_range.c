#include "ctrr_range.h"
#include <string.h>
#define READ(a,n,p) do{if(s->read(s->context,(a),(n),(p)))return -1;}while(0)
static int required(const struct ctrr_services*s,uint64_t b,uint64_t name,struct ctrr_result*r,uint64_t*lo,uint64_t*size){
 uint64_t node,wrapper,dt,length,count,end,p;
 READ(b+0x586f8,8,&node);READ(b+0x589a0,8,&wrapper);READ(wrapper,8,&dt);READ(wrapper+8,8,&length);
 if(!node){r->stop=b+0x947d4;r->origin=b+0x728e0;return 1;}
 if(node<dt||node>dt+length-8)return -1;
 READ(node,4,&count);p=node+8;end=dt+length;
 for(uint64_t i=0;i<count;i++){
  if(p>end-36)return -1;
  unsigned same=1;for(unsigned j=0;j<32;j++){
   uint64_t a,c;READ(p+j,1,&a);READ(name+j,1,&c);
   if(a!=c){same=0;break;}if(!a)break;
  }
  uint64_t n;READ(p+32,4,&n);if(n>end-p-36)return -1;
  if(same){if(n!=16){r->stop=b+0x947d4;r->origin=b+0x72908;return 1;}READ(p+36,8,lo);READ(p+44,8,size);return 0;}
  p=(p+36+n+3)&~UINT64_C(3);
 }
 r->stop=b+0x947d4;r->origin=b+0x728ec;r->property=name;r->detail=0xffffffff;return 1;
}
int sptm_ctrr_gather(const struct ctrr_services*s,uint64_t b,struct ctrr_result*r){
 static const uint32_t names[12]={0x69c0,0x6959,0x66fe,0x677f,0x6959,0x6959,0x69c0,0x69c0,0x6971,0x6978,0x698d,0x6997};
 for(unsigned i=0;i<12;i++){
  uint64_t lo,n;int status=required(s,b,b+names[i],r,&lo,&n);if(status)return status;
  r->arguments[i]=(i&1)?lo+n-1:lo;
 }
 return sptm_ctrr_publish(s,b,r->arguments,r);
}
int sptm_ctrr_publish(const struct ctrr_services*s,uint64_t b,const uint64_t a[12],struct ctrr_result*r){
 uint64_t skip,lo,hi;r->producer_entered=1;
 READ(b+0x58810,1,&skip);if(skip)return 0;
 READ(b+0x59238,8,&lo);READ(b+0x59248,8,&hi);
 if(lo<a[0]||a[1]+1<hi){r->stop=b+0x947d4;r->origin=b+0x76744;return 1;}
 READ(b+0xa51b0,1,&skip);
 if(!skip){READ(b+0x59230,8,&lo);READ(b+0x59240,8,&hi);if(lo<a[2]||a[3]+1<hi){r->stop=b+0x947d4;r->origin=b+0x768a0;return 1;}}
 for(unsigned i=0;i<12;i++){
  if(!s->write||s->write(s->context,b+0x58818+i*8,a[i]))return -1;
  r->fields_written++;
 }
 static const uint32_t bad_begin[6]={0x76758,0x76788,0x767b8,0x767e8,0x76818,0x76860};
 static const uint32_t bad_end[6]={0x76768,0x76798,0x767c8,0x767f8,0x76828,0x7687c};
 static const uint32_t bad_order[6]={0x76778,0x767a8,0x767d8,0x76808,0x76844,0x7688c};
 for(unsigned i=0;i<6;i++){
  if(a[2*i]==0||a[2*i]==UINT64_MAX){r->stop=b+0x947d4;r->origin=b+bad_begin[i];return 1;}
  if(a[2*i+1]==0||a[2*i+1]==UINT64_MAX){r->stop=b+0x947d4;r->origin=b+bad_end[i];return 1;}
  if(a[2*i]>a[2*i+1]){r->stop=b+0x947d4;r->origin=b+bad_order[i];return 1;}
 }
 static const uint32_t sites[12]={0x766c0,0x766c8,0x766d0,0x766d8,0x766e0,0x766e8,0x766f0,0x766f8,0x76700,0x76708,0x76710,0x76718};
 for(unsigned i=0;i<12;i++){
  if(!s->reg_write){r->stop=b+sites[i];return 2;}
  int status=s->reg_write(s->context,b+sites[i],a[i]);
  if(status<0)return status;
  if(status>0){r->stop=b+sites[i];return 2;}
 }
 /* Original caller still needs its explicit hardware/finite maintenance ABI. */
 r->stop=b+0x7671c;return 2;
}
