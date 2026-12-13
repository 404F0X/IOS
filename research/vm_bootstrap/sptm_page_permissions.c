/* M4/21G101 SPTM87100 and877A8, with actual instruction-PC accesses.
 * Linked/profile7 compatibility and relocated/profile8 architectural actions. */
#include "sptm_page_permissions.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_page_permissions_result*r;service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;unsigned profile,nzcv_known;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U address,U width){h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U first,U second){wr(h,pc,a,8,first);wr(h,pc,a+8,8,second);}
static void load_pair(H*h,U pc,U a,unsigned first,unsigned second){U v=rd(h,pc,a,8),w=rd(h,pc,a+8,8);h->x[first]=v;h->x[second]=w;}
static U subflags(H*h,U a,U b,unsigned bits){U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX,sign=UINT64_C(1)<<(bits-1);a&=mask;b&=mask;U r=(a-b)&mask;h->nzcv=((r&sign)?8:0)|(!r?4:0)|(a>=b?2:0)|(((a^b)&(a^r)&sign)?1:0);h->nzcv_known=1;return r;}
static void testflags(H*h,U v){h->nzcv=(v>>63?8:0)|(!v?4:0);h->nzcv_known=1;}
static U auth(H*h,unsigned kind,U pc,U word,U value){U out=h->sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))halt(h,3,pc,word,0);return out;}
static void call(H*h,U pc,U target,unsigned mask){h->x[30]=pc+4;service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,h->x,sizeof(c->arguments));service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&r):0;if(!ok||r.status||!r.returned)halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);h->known&=~UINT64_C(0x7fffe);h->nzcv_known=0;h->x[0]=r.value;memset(c,0,sizeof(*c));}
static void barrier(H*h,U pc,U word){U out=0;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,11,pc,word,&out))halt(h,3,pc,word,0);}
static void panic(H*h,unsigned which){U*x=h->x;if(which==0){x[8]=S(cbd7);x[9]=0x100;pair(h,S(87864),h->sp,x[8],x[9]);x[0]=S(cbaa);call(h,S(87870),S(94a44),1);}else if(which==1){x[8]=S(cc20);x[9]=0x20000;pair(h,S(87880),h->sp,x[8],x[9]);x[0]=S(cbf5);call(h,S(8788c),S(94a44),1);}else{x[8]=S(cc20);x[9]=0x20000;pair(h,S(8728c),h->sp,x[8],x[9]);x[0]=S(cbf5);call(h,S(87298),S(94a44),1);}}
/* The two inline PA translations retain their distinct instructions and CPU. */
static void translate(H*h,unsigned first){U*x=h->x;x[8]=rd(h,first?S(87140):S(871f4),x[20],8);if(first){x[21]=S(a5000);x[22]=S(5b000);x[23]=S(59000);}if(!(x[8]&0x100)){x[8]=rd(h,first?S(8729c):S(87244),x[22]+0xb40,8);x[9]=rd(h,first?S(872a0):S(87248),x[23]+0x220,8);x[8]=x[0]-x[8];x[0]=x[8]+x[9];return;}
 x[8]=rd(h,first?S(87154):S(871fc),x[21]+0xa58,4);if(x[8]){x[9]=first?S(a5a68):x[27];for(;;){x[11]=rd(h,first?S(87174):S(87218),x[9]-8,8);x[10]=subflags(h,x[0],x[11],64);if(x[0]>=x[11]){x[12]=rd(h,first?S(87180):S(87224),x[9]+8,4);x[11]+=x[12]<<14;subflags(h,x[11],x[0],64);if(x[11]>x[0]){x[8]=rd(h,first?S(87190):S(87234),x[9],8);x[0]=x[10]+x[8];return;}}x[9]+=24;x[8]=subflags(h,x[8],1,64);if(!x[8])break;}}
 call(h,first?S(8719c):S(871bc),S(8d558),1);
}
static void leaf(H*h,U ret){U*x=h->x;if(h->profile==8)x[30]=auth(h,17,S(87100),UINT64_C(0xd503237f),x[30]);h->sp-=0x70;for(unsigned i=0;i<6;i++){unsigned a=i==5?29:28-i*2;pair(h,S(87108)+i*4,h->sp+0x10+i*16,x[a],x[i==5?30:a-1]);}x[29]=h->sp+0x60;x[20]=S(a53f8);x[8]=rd(h,S(8712c),x[20],8);if(x[8]&0x20000)panic(h,2);x[19]=x[0];x[0]=rd(h,S(8713c),S(5bb30),8);translate(h,1);x[24]=1;x[25]=0x38;x[26]=S(fc80);x[27]=S(a5a68);
 for(;;){x[8]=x[24]*x[25]+x[26];load_pair(h,S(871c8),x[8]+0x10,8,9);x[9]&=x[19];x[8]=x[9]>>(x[8]&63);x[0]+=(U)(uint32_t)x[8]*8;x[8]=rd(h,S(871d8),x[0],8);subflags(h,x[24],3,64);if(x[24]==3)break;x[9]=(uint32_t)~(uint32_t)x[8];testflags(h,x[9]&3);if(x[9]&3){x[0]=0;break;}x[0]=x[8]&UINT64_C(0xfffffffff000);translate(h,0);x[24]++;}
 h->r->leaf_slot=x[0];for(unsigned i=0;i<6;i++){unsigned a=i?18+i*2:29;load_pair(h,S(87260)+i*4,h->sp+0x60-i*16,a,i?a-1:30);}h->sp+=0x70;U next=h->profile==8?auth(h,18,S(8727c),UINT64_C(0xd65f0fff),x[30]):ret;if(next!=ret)halt(h,4,next,next,0);
}
static void permissions(H*h,U ret){U*x=h->x;if(h->profile==8)x[30]=auth(h,17,S(877a8),UINT64_C(0xd503237f),x[30]);h->sp-=0x30;pair(h,S(877b0),h->sp+0x10,x[20],x[19]);pair(h,S(877b4),h->sp+0x20,x[29],x[30]);x[29]=h->sp+0x20;x[8]=S(a53f8);x[9]=rd(h,S(877c4),x[8],8);if(!(x[9]&0x100))panic(h,0);x[8]=rd(h,S(877cc),x[8],8);if(x[8]&0x20000)panic(h,1);x[20]=x[1];x[19]=x[0];x[30]=S(877e0);leaf(h,S(877e0));if(x[0]){x[8]=rd(h,S(877e4),x[0],8);x[8]=(uint32_t)~(uint32_t)x[8];testflags(h,x[8]&3);if(!(x[8]&3)){x[8]=rd(h,S(877f4),x[0],8);subflags(h,(uint32_t)x[20],16,32);if((uint32_t)x[20]>=16){x[0]=S(d416);call(h,S(87898),S(94a84),1);}x[9]=((uint32_t)x[20]<<4)&0xc0;x[10]=(uint32_t)x[20]&3;x[9]|=x[10]<<53;x[10]=UINT64_C(0xff9fffffffffff23);h->r->old_pte=x[8];x[8]=(x[8]&x[10])|x[9];h->r->new_pte=x[8];wr(h,S(87820),x[0],8,x[8]);}}
 barrier(h,S(87824),UINT64_C(0xd5033a9f));x[0]=rd(h,S(8782c),S(5bb30),8);x[1]=x[19];x[2]=1;x[3]=1;call(h,S(8783c),S(86c4c),15);barrier(h,S(87840),UINT64_C(0xd5033b9f));barrier(h,S(87844),UINT64_C(0xd5033fdf));load_pair(h,S(87848),h->sp+0x20,29,30);load_pair(h,S(8784c),h->sp+0x10,20,19);h->sp+=0x30;U next=h->profile==8?auth(h,18,S(87854),UINT64_C(0xd65f0fff),x[30]):ret;if(next!=ret)halt(h,4,next,next,0);
}
static void execute_permissions(H *h, U entry, U ret) {
    if (setjmp(h->escape)) return;
    if (h->profile != 7 && h->profile != 8) halt(h, 3, entry, UINT64_C(0xd503237f), 8);
    if (entry == S(87100)) leaf(h, ret);
    else if (entry == S(877a8)) permissions(h, ret);
    else halt(h, 4, entry, entry, 0);
    h->r->value = h->x[0];
    h->r->returned = 1;
    h->r->stop = ret;
}

int vm_sptm_page_permissions_state_at_reference(
    const mapper_bus *b, U base, U entry, const U input[31], U sp, U ret,
    unsigned profile, service_table_invoke_fn invoke, void *opaque,
    sptm_page_permissions_result *r, sptm_page_permissions_state *state) {
    if (!r) return 4;
    memset(r, 0, sizeof(*r));
    H h = {.b=b, .r=r, .invoke=invoke, .opaque=opaque, .base=base,
           .sp=sp, .profile=profile, .known=UINT64_C(0x7fffffff)};
    if (input) memcpy(h.x, input, sizeof(h.x));
    execute_permissions(&h, entry, ret);
    if (state) {
        memcpy(state->x, h.x, sizeof(h.x));
        state->known_mask = h.known;
        state->sp = h.sp;
        state->sp_known = 1;
        state->nzcv = h.nzcv;
        state->nzcv_known = h.nzcv_known;
    }
    return (int)r->status;
}
int vm_sptm_page_permissions_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_page_permissions_result*r){return vm_sptm_page_permissions_state_at_reference(b,base,entry,x,sp,ret,profile,invoke,opaque,r,0);}
int vm_sptm_page_permissions_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_page_permissions_result*r){return vm_sptm_page_permissions_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);}
