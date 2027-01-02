/* Actual post750D8 caller; independently retained state, not a main reset. */
#include "sptm_boot_entry_caller.h"
/* Reuse the existing checked setter without changing its public entry ABI.
 * The internal interpreter's strict return-PC boundary supplies a child
 * continuation point after its real RETAB. */
#define Context DispatcherContext
#include "sptm_sart_dispatch.c"
#undef Context
#undef S
#undef BIT

typedef struct {const mapper_bus*bus;U base,pc;sptm_boot_allocate_state s;
 sptm_io_ranges_result*r;jmp_buf fault;} Caller;
#define S(off) (h->base+UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1)<<(n))
static void c_halt(Caller*h,unsigned status,U pc,U missing,U width){
 h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->fault,1);
}
static U c_reg(Caller*h,unsigned n){
 if(n==32)return 0;
 if(n==31){if(!h->s.sp_known)c_halt(h,5,h->pc,31,8);return h->s.sp;}
 if(!(h->s.known_mask&BIT(n)))c_halt(h,5,h->pc,n,8);
 return h->s.x[n];
}
static void c_set(Caller*h,unsigned n,U value){
 if(n==31){h->s.sp=value;h->s.sp_known=1;}
 else{h->s.x[n]=value;h->s.known_mask|=BIT(n);}
}
static void c_move(Caller*h,unsigned to,unsigned from,unsigned bits){
 U v=h->s.x[from],known=h->s.known_mask&BIT(from);
 c_set(h,to,bits==32?(uint32_t)v:v);if(!known)h->s.known_mask&=~BIT(to);
}
static U c_read(Caller*h,U address,unsigned width){U value=0;
 if(!h->bus->read||!h->bus->read(h->bus->opaque,h->pc,address,width,&value))c_halt(h,1,h->pc,address,width);
 h->r->reads++;return width==8?value:value&(BIT(width*8)-1);
}
static void c_write(Caller*h,U address,unsigned width,U value){
 if(!h->bus->write||!h->bus->write(h->bus->opaque,h->pc,address,width,value))c_halt(h,2,h->pc,address,width);
 h->r->writes++;
}
static U c_action(Caller*h,unsigned kind,U word,U operand,U modifier){
 U value=modifier;h->r->actions++;
 if(!h->bus->action||!h->bus->action(h->bus->opaque,kind,h->pc,operand,&value))c_halt(h,3,h->pc,word,0);
 return value;
}
static U c_flags(Caller*h,U a,U b){U v=a+b;
 h->s.nzcv=((v>>63)<<3)|(!v?4:0)|(v<a?2:0)|(((~(a^b))&(a^v))>>63);
 h->s.nzcv_known=1;return v;
}
static unsigned c_eq(Caller*h){if(!h->s.nzcv_known)c_halt(h,5,h->pc,32,0);return!!(h->s.nzcv&4);}
static void c_pending(Caller*h,U target){
 U ret=h->pc+4;c_set(h,30,ret);
 h->r->pending=(service_table_call){.pc=h->pc,.target=target,.return_pc=ret,
  .defined_argument_mask=h->s.known_mask&255};
 memcpy(h->r->pending.arguments,h->s.x,sizeof(h->r->pending.arguments));
 c_halt(h,4,target,target,0);
}
static U c_setter(Caller*h){
 U ret=h->pc+4;c_set(h,30,ret);
 sptm_io_ranges_result result={0};
 DispatcherContext child={.bus=h->bus,.base=h->base,.pc=S(8ed24),.s=&h->s,.r=&result};
 execute(&child);
 h->r->reads+=result.reads;h->r->writes+=result.writes;h->r->actions+=result.actions;
 if(result.status==4&&result.stop==ret&&child.child_return==ret)return ret;
 if(result.status==4&&(result.stop==S(8edb8)||result.stop==S(8ee20)))return result.stop;
 h->r->pending=result.pending;c_halt(h,result.status,result.stop,result.missing,result.width);return 0;
}
static void c_execute(Caller*h){if(setjmp(h->fault))return;
 for(;;){U next=h->pc+4;
 switch(h->pc-h->base){
/* BEGIN FIXED CALLER */
 case 0x750dc: /* 100CF770 adr x16, #0x8efc8 */ c_set(h,16,S(8efc8)); break;
 case 0x750e0: /* D503201F nop  */  break;
 case 0x750e4: /* DAC123F0 paciza x16 */ c_set(h,16,c_action(h,21,UINT64_C(0xdac123f0),c_reg(h,16),0)); break;
 case 0x750e8: /* AA1003F3 mov x19, x16 */ c_move(h,19,16,64); break;
 case 0x750ec: /* 52800000 mov w0, #0 */ c_set(h,0,(uint32_t)(UINT64_C(0x0))); break;
 case 0x750f0: /* AA1003E1 mov x1, x16 */ c_move(h,1,16,64); break;
 case 0x750f4: /* 52800042 mov w2, #2 */ c_set(h,2,(uint32_t)(UINT64_C(0x2))); break;
 case 0x750f8: /* 9400670B bl #0x8ed24 */ next=c_setter(h); break;
 case 0x750fc: /* 52800020 mov w0, #1 */ c_set(h,0,(uint32_t)(UINT64_C(0x1))); break;
 case 0x75100: /* AA1303E1 mov x1, x19 */ c_move(h,1,19,64); break;
 case 0x75104: /* 52800082 mov w2, #4 */ c_set(h,2,(uint32_t)(UINT64_C(0x4))); break;
 case 0x75108: /* 94006707 bl #0x8ed24 */ next=c_setter(h); break;
 case 0x7510c: /* 52800040 mov w0, #2 */ c_set(h,0,(uint32_t)(UINT64_C(0x2))); break;
 case 0x75110: /* AA1303E1 mov x1, x19 */ c_move(h,1,19,64); break;
 case 0x75114: /* 52800102 mov w2, #8 */ c_set(h,2,(uint32_t)(UINT64_C(0x8))); break;
 case 0x75118: /* 94006703 bl #0x8ed24 */ next=c_setter(h); break;
 case 0x7511c: /* 52A00088 mov w8, #0x40000 */ c_set(h,8,(uint32_t)(UINT64_C(0x40000))); break;
 case 0x75120: /* F8683388 ldsetl x8, x8, [x28] */ {U address=c_reg(h,28),add=c_reg(h,8),old=c_read(h,address,8);c_write(h,address,8,old|add);c_set(h,8,old);(void)c_action(h,11,UINT64_C(0xf8683388),UINT64_C(0xf8683388),0);} break;
 case 0x75124: /* 369003E8 tbz w8, #0x12, #0x751a0 */ if(!((uint32_t)c_reg(h,8)&BIT(18)))next=S(751a0); break;
 case 0x75128: /* 52A00089 mov w9, #0x40000 */ c_set(h,9,(uint32_t)(UINT64_C(0x40000))); break;
 case 0x7512c: /* 17FFFE75 b #0x74b00 */ next=S(74b00); break;
 case 0x751a0: /* F9437288 ldr x8, [x20, #0x6e0] */ c_set(h,8,c_read(h,c_reg(h,20)+1760,8)); break;
 case 0x751a4: /* B100051F cmn x8, #1 */ (void)c_flags(h,c_reg(h,8),UINT64_C(0x1)); break;
 case 0x751a8: /* 54000140 b.eq #0x751d0 */ if(c_eq(h))next=S(751d0); break;
 case 0x751ac: /* 52800028 mov w8, #1 */ c_set(h,8,(uint32_t)(UINT64_C(0x1))); break;
 case 0x751b0: /* F0FFFF09 adrp x9, #0x58000 */ c_set(h,9,S(58000)); break;
 case 0x751b4: /* 39088128 strb w8, [x9, #0x220] */ c_write(h,c_reg(h,9)+544,1,(uint32_t)c_reg(h,8)); break;
 case 0x751b8: /* 94000233 bl #0x75a84 */ c_pending(h,S(75a84)); break;
 case 0x751bc: /* 10F17CA0 adr x0, #0x58150 */ c_set(h,0,S(58150)); break;
 case 0x751c0: /* D503201F nop  */  break;
 case 0x751c4: /* 94004A2C bl #0x87a74 */ c_pending(h,S(87a74)); break;
 case 0x751c8: /* 97FFAF14 bl #0x60e18 */ c_pending(h,S(60e18)); break;
 case 0x751cc: /* D4200020 brk #1 */ c_halt(h,4,h->pc,UINT64_C(0xd4200020),0); break;
 case 0x751d0: /* F0FFFF08 adrp x8, #0x58000 */ c_set(h,8,S(58000)); break;
 case 0x751d4: /* 3908811F strb wzr, [x8, #0x220] */ c_write(h,c_reg(h,8)+544,1,(uint32_t)c_reg(h,32)); break;
 case 0x751d8: /* 97FFF608 bl #0x729f8 */ c_pending(h,S(729f8)); break;
 case 0x751dc: /* 94000265 bl #0x75b70 */ c_pending(h,S(75b70)); break;
 case 0x751e0: /* 1017E880 adr x0, #0xa4ef0 */ c_set(h,0,S(a4ef0)); break;
 case 0x751e4: /* D503201F nop  */  break;
 case 0x751e8: /* 97FFAEFE bl #0x60de0 */ c_pending(h,S(60de0)); break;
 case 0x751ec: /* D4200020 brk #1 */ c_halt(h,4,h->pc,UINT64_C(0xd4200020),0); break;
 case 0x8edb8: /* 2A0003E9 mov w9, w0 */ c_move(h,9,0,32); break;
 case 0x8edbc: /* 30BFD34A adr x10, #0xe825 */ c_set(h,10,S(e825)); break;
 case 0x8edc0: /* D503201F nop  */  break;
 case 0x8edc4: /* A9048BEA stp x10, x2, [sp, #0x48] */ {U address=c_reg(h,31)+72,first=c_reg(h,10),second=c_reg(h,2);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8edc8: /* F90023E1 str x1, [sp, #0x40] */ c_write(h,c_reg(h,31)+64,8,c_reg(h,1)); break;
 case 0x8edcc: /* 50BFD24A adr x10, #0xe816 */ c_set(h,10,S(e816)); break;
 case 0x8edd0: /* D503201F nop  */  break;
 case 0x8edd4: /* 30BFD1CB adr x11, #0xe80d */ c_set(h,11,S(e80d)); break;
 case 0x8edd8: /* D503201F nop  */  break;
 case 0x8eddc: /* A9022FE8 stp x8, x11, [sp, #0x20] */ {U address=c_reg(h,31)+32,first=c_reg(h,8),second=c_reg(h,11);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ede0: /* 30BFC168 adr x8, #0xe60d */ c_set(h,8,S(e60d)); break;
 case 0x8ede4: /* D503201F nop  */  break;
 case 0x8ede8: /* 52806A4B mov w11, #0x352 */ c_set(h,11,(uint32_t)(UINT64_C(0x352))); break;
 case 0x8edec: /* A90123EB stp x11, x8, [sp, #0x10] */ {U address=c_reg(h,31)+16,first=c_reg(h,11),second=c_reg(h,8);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8edf0: /* 50BFC088 adr x8, #0xe602 */ c_set(h,8,S(e602)); break;
 case 0x8edf4: /* D503201F nop  */  break;
 case 0x8edf8: /* 10BFCFCB adr x11, #0xe7f0 */ c_set(h,11,S(e7f0)); break;
 case 0x8edfc: /* D503201F nop  */  break;
 case 0x8ee00: /* A90023EB stp x11, x8, [sp] */ {U address=c_reg(h,31)+0,first=c_reg(h,11),second=c_reg(h,8);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ee04: /* 70BFF1E1 adr x1, #0xec43 */ c_set(h,1,S(ec43)); break;
 case 0x8ee08: /* D503201F nop  */  break;
 case 0x8ee0c: /* A9032BE9 stp x9, x10, [sp, #0x30] */ {U address=c_reg(h,31)+48,first=c_reg(h,9),second=c_reg(h,10);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ee10: /* 52800440 mov w0, #0x22 */ c_set(h,0,(uint32_t)(UINT64_C(0x22))); break;
 case 0x8ee14: /* 94001714 bl #0x94a64 */ c_pending(h,S(94a64)); break;
 case 0x8ee20: /* F90023EB str x11, [sp, #0x40] */ c_write(h,c_reg(h,31)+64,8,c_reg(h,11)); break;
 case 0x8ee24: /* 30BFD06A adr x10, #0xe831 */ c_set(h,10,S(e831)); break;
 case 0x8ee28: /* D503201F nop  */  break;
 case 0x8ee2c: /* 30BFCF0B adr x11, #0xe80d */ c_set(h,11,S(e80d)); break;
 case 0x8ee30: /* D503201F nop  */  break;
 case 0x8ee34: /* A9032BE9 stp x9, x10, [sp, #0x30] */ {U address=c_reg(h,31)+48,first=c_reg(h,9),second=c_reg(h,10);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ee38: /* A9022FE8 stp x8, x11, [sp, #0x20] */ {U address=c_reg(h,31)+32,first=c_reg(h,8),second=c_reg(h,11);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ee3c: /* 30BFBE88 adr x8, #0xe60d */ c_set(h,8,S(e60d)); break;
 case 0x8ee40: /* D503201F nop  */  break;
 case 0x8ee44: /* 52806B29 mov w9, #0x359 */ c_set(h,9,(uint32_t)(UINT64_C(0x359))); break;
 case 0x8ee48: /* 50BFBDCA adr x10, #0xe602 */ c_set(h,10,S(e602)); break;
 case 0x8ee4c: /* D503201F nop  */  break;
 case 0x8ee50: /* A90123E9 stp x9, x8, [sp, #0x10] */ {U address=c_reg(h,31)+16,first=c_reg(h,9),second=c_reg(h,8);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ee54: /* 10BFCCE8 adr x8, #0xe7f0 */ c_set(h,8,S(e7f0)); break;
 case 0x8ee58: /* D503201F nop  */  break;
 case 0x8ee5c: /* 10BFF801 adr x1, #0xed5c */ c_set(h,1,S(ed5c)); break;
 case 0x8ee60: /* D503201F nop  */  break;
 case 0x8ee64: /* A9002BE8 stp x8, x10, [sp] */ {U address=c_reg(h,31)+0,first=c_reg(h,8),second=c_reg(h,10);c_write(h,address,8,first);c_write(h,address+8,8,second);} break;
 case 0x8ee68: /* 52800440 mov w0, #0x22 */ c_set(h,0,(uint32_t)(UINT64_C(0x22))); break;
 case 0x8ee6c: /* 940016FE bl #0x94a64 */ c_pending(h,S(94a64)); break;
/* END FIXED CALLER */
 default:c_halt(h,4,h->pc,h->pc,0);
 }
 h->pc=next;
 }
}
int vm_sptm_boot_entry_caller_reference(const mapper_bus*bus,U base,
 const sptm_boot_allocate_state*input,sptm_io_ranges_result*result,sptm_boot_allocate_state*out){
 if(!bus||!input||!result||!out)return 4;
 memset(result,0,sizeof(*result));Caller h={.bus=bus,.base=base,.pc=base+UINT64_C(0x750dc),.s=*input,.r=result};
 c_execute(&h);*out=h.s;result->value=h.s.x[0];return(int)result->status;
}
