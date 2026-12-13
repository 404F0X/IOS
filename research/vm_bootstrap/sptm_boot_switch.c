/* Original89098 active-frame phase/header publication; no completed callee service. */
#include "sptm_boot_switch.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;mapper_bus child;sptm_boot_switch_result*r;sptm_boot_allocate_state s;U base,outer_ret,signed_lr,diag_size;unsigned profile,diag_size_known;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static void set(H*h,unsigned reg,U v){h->s.x[reg]=v;h->s.known_mask|=UINT64_C(1)<<reg;}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static U act(H*h,unsigned kind,U pc,U operand){U out=0;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,operand,0);return out;}
static void cmp(H*h,U a,U b,unsigned bits){U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX,sign=UINT64_C(1)<<(bits-1),d=(a-b)&mask;a&=mask;b&=mask;h->s.nzcv=((d&sign)?8:0)|(!d?4:0)|(a>=b?2:0)|(((a^b)&(a^d)&sign)?1:0);h->s.nzcv_known=1;}
static void pending(H*h,U pc,U target,unsigned mask){service_table_call*q=&h->r->pending;memset(q,0,sizeof(*q));q->pc=pc;q->target=target;q->return_pc=pc+4;q->defined_argument_mask=mask;memcpy(q->arguments,h->s.x,sizeof(q->arguments));set(h,30,pc+4);service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,q,&r);stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);}
static int child_read(void*o,U pc,U a,unsigned n,U*v){H*h=o;int ok=h->b&&h->b->read&&h->b->read(h->b->opaque,pc,a,n,v);if(ok&&pc==S(728c0)&&n==4){h->diag_size=(uint32_t)*v;h->diag_size_known=1;}return ok;}
static int child_write(void*o,U pc,U a,unsigned n,U v){H*h=o;return h->b&&h->b->write&&h->b->write(h->b->opaque,pc,a,n,v);}
static int child_action(void*o,unsigned kind,U pc,U operand,U*out){H*h=o;int ok=h->b&&h->b->action&&h->b->action(h->b->opaque,kind,pc,operand,out);if(ok&&kind==18&&pc==h->outer_ret)h->signed_lr=operand;return ok;}
static U helper(H*h,U pc,U entry){
 /*72858 saves incoming X19/X20/X29; nested726A0 also saves X21..X28.*/
 U missing=UINT64_C(0x3ff80000)&~h->s.known_mask;if(missing)stop(h,4,pc,missing,0);
 U caller_sp=h->s.sp,name=h->s.x[0],flag=h->s.x[1],old20=h->s.x[20],callee_known=h->s.known_mask,old_nzcv=h->s.nzcv;unsigned old_nzcv_known=h->s.nzcv_known;
 U ret=pc+4;h->diag_size_known=0;set(h,30,ret);h->outer_ret=entry==S(72858)?S(728dc):S(727a8);h->signed_lr=ret;sptm_debug_header_result r;
 vm_sptm_debug_header_at_reference(&h->child,h->base,entry,h->s.x,h->s.sp,ret,h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 /* The helper API exposes memory/PAuth and its return value, not volatile CPU. */
 h->s.known_mask&=~UINT64_C(0x7ffff);h->s.nzcv_known=0;
 if(r.status||!r.returned){
  h->r->pending=r.pending;
  /* No helper epilogue has retired: invalidate its changed frame/registers. */
  h->s.known_mask&=~UINT64_C(0x7ff80000);h->s.sp_known=0;
  U callpc=r.pending.pc;
  if(entry==S(72858)&&(callpc==S(728e8)||callpc==S(72904)||callpc==S(72920))){
   /*7285C/68/6C establish this frame before all three own diagnostics.
    * The latter two are after726A0's real restoring epilogue; X21..28
    * therefore equal the incoming required-helper values, not its locals. */
   h->s.sp=caller_sp-0x50;h->s.sp_known=1;
   h->s.known_mask|=callee_known&UINT64_C(0x1fe00000);
   set(h,19,name);set(h,29,caller_sp-0x10);
   set(h,20,callpc==S(728e8)?old20:flag);
   for(unsigned j=0;j<8;j++)if(r.pending.defined_argument_mask&(1u<<j))set(h,j,r.pending.arguments[j]);
   set(h,30,r.pending.return_pc);
   if(callpc==S(728e8)){h->s.nzcv=old_nzcv;h->s.nzcv_known=old_nzcv_known;}
   else if(callpc==S(72904)){set(h,8,S(6b5e));cmp(h,flag,0,32);}
   else{set(h,9,S(6b5e));if(h->diag_size_known){set(h,8,h->diag_size);cmp(h,h->diag_size,16,32);}}
  }
  stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
 }
 set(h,0,r.value);set(h,30,h->signed_lr);return r.value;
}
static void translate(H*h,unsigned i){
 static const unsigned phase[]={0x890b8,0x8916c,0x89214,0x89314},count[]={0x890c0,0x89174,0x8921c,0x89320},physical[]={0x890e4,0x89194,0x8923c,0x89340},pages[]={0x890f0,0x891a0,0x89248,0x8934c},virtuals[]={0x89100,0x891b0,0x89258,0x8935c},fallback[]={0x8910c,0x891bc,0x89264,0x89374},decrement[]={0x890dc,0x8918c,0x89234,0x89338},linear[]={0x89bf4,0x89c0c,0x89c20,0x89d48};
 U*x=h->s.x;set(h,8,get(h,h->base+phase[i],x[21],8));if(i==3)set(h,23,S(5b000));
 if(!(x[8]&0x100)){set(h,8,get(h,h->base+linear[i],x[23]+0xb40,8));set(h,9,get(h,h->base+linear[i]+4,x[24]+0x220,8));set(h,8,x[0]-x[8]);set(h,0,x[8]+x[9]);if(!i)set(h,20,S(59000));h->r->converted++;return;}
 set(h,8,get(h,h->base+count[i],x[27]+0xa58,4));if(!i)set(h,20,S(59000));if(!x[8])pending(h,h->base+fallback[i],S(8d558),1);
 set(h,9,S(a5a68));for(;;){set(h,11,get(h,h->base+physical[i],x[9]-8,8));set(h,10,x[0]-x[11]);cmp(h,x[0],x[11],64);
  if(x[0]>=x[11]){set(h,12,get(h,h->base+pages[i],x[9]+8,4));set(h,11,x[11]+(x[12]<<14));cmp(h,x[11],x[0],64);if(x[11]>x[0])break;}
  set(h,9,x[9]+24);set(h,8,x[8]-1);cmp(h,x[8]+1,1,64);if(!x[8])pending(h,h->base+fallback[i],S(8d558),1);
 }
 (void)decrement;set(h,8,get(h,h->base+virtuals[i],x[9],8));set(h,0,x[10]+x[8]);h->r->converted++;
}
static void region_bytes(H*h,unsigned i){
 static const unsigned pcs[3][8]={{0x8911c,0x89124,0x8912c,0x89134,0x8913c,0x89144,0x8914c,0x89154},{0x891c4,0x891cc,0x891d4,0x891dc,0x891e4,0x891ec,0x891f4,0x891fc},{0x89268,0x89270,0x89278,0x89280,0x89288,0x89294,0x8929c,0x892a4}};
 static const unsigned shifts[]={0,40,24,16,8,32,56,48},offs[]={0,5,3,2,1,4,7,6};U*x=h->s.x;U a=S(65010)+8*i;
 if(i<2)set(h,8,a);else set(h,19,a);
 for(unsigned j=0;j<8;j++){if(j){unsigned reg=i<2?9:8;set(h,reg,x[0]>>shifts[j]);}if(j==5){if(i<2)set(h,8,a+4);else set(h,9,a+4);}put(h,h->base+pcs[i][j],a+offs[j],1,x[0]>>shifts[j]);}
}
static void run(H*h){U*x=h->s.x;set(h,8,0x100);(void)act(h,11,S(8909c),UINT64_C(0xf86832a8));U old=get(h,S(8909c),x[21],8);put(h,S(8909c),x[21],8,old|0x100);set(h,8,old);h->r->phase_flags=old|0x100;
 if(old&0x100){set(h,9,0x100);set(h,10,S(cb91));put(h,S(89d18),h->s.sp+8,8,x[8]);put(h,S(89d18),h->s.sp+16,8,x[9]);put(h,S(89d1c),h->s.sp,8,x[10]);set(h,0,S(cb43));pending(h,S(89d28),S(94a84),1);}
 static const unsigned names[]={0x66ec,0x66f4,0x66fe},calls[]={0x890b0,0x89164,0x8920c},loads[]={0x890b4,0x89168,0x89210};
 for(unsigned i=0;i<3;i++){set(h,0,h->base+names[i]);set(h,1,1);U p=helper(h,h->base+calls[i],S(72858));set(h,0,get(h,h->base+loads[i],p,8));translate(h,i);if(!i)set(h,19,S(65000));region_bytes(h,i);}
 put(h,S(892a8),x[19]-0x17,1,0);set(h,8,3);put(h,S(892b0),x[19]-0x18,1,3);set(h,19,x[19]-0x18);put(h,S(892b4),x[19]+3,1,0);put(h,S(892b8),x[19]+2,1,0);
 set(h,0,get(h,S(892c0),S(586f8),8));if(!x[0]){set(h,0,S(6b1e));pending(h,S(89c3c),S(94a84),1);}
 put(h,S(892c8),h->s.sp+0x48,8,0);put(h,S(892cc),h->s.sp+0x44,4,0);set(h,8,get(h,S(892d4),S(589a0),8));set(h,4,get(h,S(892d8),x[8],8));set(h,5,get(h,S(892d8),x[8]+8,8));set(h,23,S(6705));set(h,2,h->s.sp+0x48);set(h,3,h->s.sp+0x44);set(h,1,x[23]);U rc=helper(h,S(892f0),S(726a0));cmp(h,rc,1,32);
 if((uint32_t)rc==1){set(h,8,get(h,S(892fc),h->s.sp+0x44,4));cmp(h,x[8],16,32);if(x[8]!=16){set(h,9,S(6b5e));put(h,S(89d34),h->s.sp+8,8,x[23]);put(h,S(89d34),h->s.sp+16,8,x[8]);put(h,S(89d38),h->s.sp,8,x[9]);set(h,0,S(8146));pending(h,S(89d44),S(94a84),1);}set(h,8,get(h,S(89308),h->s.sp+0x48,8));if(x[8]){set(h,0,get(h,S(89310),x[8],8));translate(h,3);}else{set(h,0,0);set(h,23,S(5b000));}}
 else{set(h,0,0);set(h,23,S(5b000));}
 set(h,8,S(65028));put(h,S(89380),x[8],8,x[0]);h->r->value=x[0];(void)act(h,11,S(89384),UINT64_C(0xd5033a9f));(void)act(h,11,S(89388),UINT64_C(0xd5033b9f));set(h,9,act(h,12,S(8938c),UINT64_C(0xd5382009)));set(h,8,get(h,S(89394),S(5bb38),8));set(h,8,x[8]&UINT64_C(0xffffffffffff));cmp(h,x[9],x[8],64);if(x[9]==x[8])stop(h,4,S(893a8),S(893a8),0);h->r->stop=S(893a4);
}
int vm_sptm_boot_switch_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_boot_allocate_state*input,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_switch_result*r,sptm_boot_allocate_state*out){if(!r)return 4;memset(r,0,sizeof(*r));H h={.b=b,.base=base,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};if(input)h.s=*input;h.child=(mapper_bus){&h,child_read,child_read,child_write,child_action};if(!setjmp(h.fault)){if(entry!=base+0x89098||!input)stop(&h,4,entry,entry,0);if(!input->sp_known||(input->known_mask&UINT64_C(0x200000))==0)stop(&h,4,entry,UINT64_C(0x200000)&~input->known_mask,0);if(profile!=7&&profile!=8)stop(&h,3,entry,profile,0);run(&h);}if(out)*out=h.s;return(int)r->status;}
