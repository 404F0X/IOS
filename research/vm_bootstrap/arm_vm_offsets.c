/* Actual 21G93 arm_vm_init suffix8150F60..8151298.
 * Structured VM state publication and Mach-O image-offset scans. Image
 * bytes, debug links and every upstream runtime value come from this Bus.
 * The original AuxKC and pmap calls retain their real pending boundaries. */
#include "arm_vm_offsets.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;arm_vm_offsets_result*r;U sp,x[31];unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U first,U second){wr(h,pc,a,8,first);wr(h,pc,a+8,8,second);}
static U call(H*h,U pc,U target,U a0,U a1,unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};c->arguments[0]=a0;c->arguments[1]=a1;
 service_table_callee_result q={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&q):0;
 if(!ok||q.status||!q.returned)stop(h,q.status?q.status:4,q.stop?q.stop:target,q.missing,q.width);
 memset(c,0,sizeof(*c));return q.value;
}
static U compare(H*h,U pc,U command){
 U x[31];memcpy(x,h->x,sizeof(x));x[0]=command+8;x[1]=K(70a221a);x[2]=16;x[30]=pc+4;macho_query_result q;
 vm_macho_query_reference(h->b,K(7fc6950),x,h->sp,pc+4,h->profile,h->invoke,h->opaque,&q);
 h->r->reads+=q.reads;h->r->writes+=q.writes;h->r->actions+=q.actions;
 if(q.status||!q.returned){h->r->pending=q.pending;stop(h,q.status?q.status:4,q.stop,q.missing,q.width);}return q.value;
}
/* Distinct PCs bind two inlined instances of the same source-level scan;
 * these are semantic query sites, not an instruction dispatch table. */
typedef struct {
 U args_load,debug_load,image_load,slid_store,find_type,find_step,comparison;
 U base_load,base_store,slid_reload,slide_store,count_load;
 U max_type,max_pair,max_step,top_store,slid_top_store,output;
} ImageSites;
static const ImageSites image_sites[2]={
 {K(81510e0),K(81510e4),K(81510e8),K(81510f0),K(8151118),K(815110c),K(8151130),
  K(8151140),K(8151144),K(8151148),K(8151150),K(8151154),
  K(8151174),K(8151180),K(8151164),K(81511a0),K(81511a8),K(7ad5220)},
 {K(81511ac),K(81511b0),K(81511b4),K(81511bc),K(81511e4),K(81511d8),K(81511fc),
  K(815120c),K(8151210),K(8151214),K(815121c),K(8151220),
  K(8151244),K(8151250),K(8151234),K(8151274),K(815127c),K(7ad5248)}
};
static void image_offsets(H*h,unsigned txm){
 const ImageSites*p=&image_sites[txm];U args=rd(h,p->args_load,K(7ad54b0),8),debug=rd(h,p->debug_load,args+0x60,8),header=rd(h,p->image_load,debug+(txm?0x20:0x10),8);
 wr(h,p->slid_store,p->output+0x10,8,header);if(txm)h->r->txm_base=header;else h->r->sptm_base=header;
 U command=header+32;
 for(;;){
  if(rd(h,p->find_type,command,4)==0x19&&!(uint32_t)compare(h,p->comparison,command))break;
  command+=rd(h,p->find_step,command+4,4);
 }
 U unslid=rd(h,p->base_load,command+0x18,8);wr(h,p->base_store,p->output,8,unslid);
 U slid=rd(h,p->slid_reload,p->output+0x10,8),slide=slid-unslid;wr(h,p->slide_store,p->output+0x20,8,slide);
 U count=rd(h,p->count_load,header+0x10,4),highest=0;
 if(txm)(void)rd(h,count?K(815122c):K(8151268),h->sp+0x40,8);
 command=header+32;
 while(count){
  if(rd(h,p->max_type,command,4)==0x19){
   U addr=rd(h,p->max_pair,command+0x18,8),size=rd(h,p->max_pair,command+0x20,8),end=addr+size;if(end>highest)highest=end;
  }
  command+=rd(h,p->max_step,command+4,4);count--;
 }
 wr(h,p->top_store,p->output+8,8,highest);wr(h,p->slid_top_store,p->output+0x18,8,slide+highest);
 if(txm)h->r->txm_top=slide+highest;else h->r->sptm_top=slide+highest;
}
static U auxkc(H*h,U header,U base){
 (void)call(h,K(8150f9c),K(814f0d8),header,base,3);
 U lowest=rd(h,K(8150fa4),K(79d8980),8),kernel_lowest=rd(h,K(8150fac),K(79d9038),8);
 if(lowest!=kernel_lowest){
  U a=rd(h,K(8151634),K(79d8980),8),b=rd(h,K(8151638),K(79d9038),8),mh=rd(h,K(815163c),K(79d9050),8),kb=rd(h,K(8151640),K(79d9058),8);
  pair(h,K(8151650),h->sp+0x20,K(705b5fb),0x4b8);pair(h,K(8151654),h->sp+0x10,mh,kb);pair(h,K(8151658),h->sp,a,b);
  (void)call(h,K(8151664),K(872d078),K(705b8f0),0,1);stop(h,4,K(8151668),K(8151668),0);
 }
 U high=rd(h,K(8150fbc),K(79d8988),8),high_ro=rd(h,K(8150fc4),K(79d8998),8);
 if(high>high_ro){wr(h,K(8150fd0),K(79d8998),8,high);high_ro=high;}
 U rx=rd(h,K(8150fdc),K(79d8990),8),kernel_rx=rd(h,K(8150fe4),K(79d9040),8);
 if(rx<kernel_rx)wr(h,K(8150ff4),K(79d9040),8,rx);
 U current=rd(h,K(8150ffc),K(79d9048),8);if(high_ro>current)wr(h,K(8151008),K(79d9048),8,high_ro);
 U ro=rd(h,K(8151010),K(79d89a0),8),text=rd(h,K(8151018),K(7ad5490),8);if(ro<text)wr(h,K(8151024),K(7ad5490),8,ro);return ro<text?ro:text;
}
static void run(H*h){
 wr(h,K(8150f6c),K(abebb68),8,K(7a65238));wr(h,K(8150f78),K(79d89dc),4,1);
 U mh=rd(h,K(8150f80),K(79d9050),8),lowest;
 if(mh){U base=rd(h,K(8150f94),K(79d9058),8);if(base){lowest=auxkc(h,mh,base);}else lowest=rd(h,K(8151034),K(7ad5490),8);}
 else lowest=rd(h,K(8151034),K(7ad5490),8);
 U size=rd(h,K(815103c),K(ab9bfb0),8),available=rd(h,K(8151044),K(79d90e8),8),phys=rd(h,K(8151048),K(7a93b30),8);
 h->r->sane_size=size-available+phys;wr(h,K(8151058),K(ab9a148),8,h->r->sane_size);h->r->max_mem=size;wr(h,K(8151060),K(aba2ac0),8,size);
 h->r->slid_base=lowest;wr(h,K(8151068),K(7ad5210),8,lowest);
 U text=rd(h,K(815106c),h->x[23]+0x10,8);wr(h,K(8151074),K(7a92d38),8,text);U flags=rd(h,K(8151078),h->x[21]+0x18,4),end,size_address,top_address;
 if(flags&UINT64_C(0x80000000)){end=rd(h,K(81510b0),K(79d9140),8);size_address=K(79d9148);top_address=K(79d9250);}
 else{U a=rd(h,K(8151084),K(79d9128),8),b=rd(h,K(815108c),K(79d9130),8);end=text+a+b;size_address=K(79d9140);top_address=K(79d9248);}
 end+=rd(h,K(81510c4),size_address,8);wr(h,K(81510d0),K(7a91c78),8,end);h->r->slid_top=rd(h,K(81510d4),top_address,8);wr(h,K(81510dc),K(7ad5218),8,h->r->slid_top);
 image_offsets(h,0);image_offsets(h,1);
 U dynamic=rd(h,K(8151284),h->sp+0x38,8);dynamic=(dynamic+UINT64_C(0x1ffffff))&~UINT64_C(0x1ffffff);h->r->dynamic_memory_begin=dynamic;h->r->value=dynamic;
 (void)call(h,K(8151294),K(8141acc),dynamic,0,1);stop(h,4,K(8151298),K(8151298),0);
}
int vm_arm_vm_offsets_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,arm_vm_offsets_result*r){
 (void)ret;memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.profile=profile,.invoke=invoke,.opaque=opaque};memcpy(h.x,x,sizeof(h.x));if(setjmp(h.fault))return (int)r->status;
 if(entry!=K(8150f60))stop(&h,4,entry,entry,0);
 run(&h);return (int)r->status;
}
