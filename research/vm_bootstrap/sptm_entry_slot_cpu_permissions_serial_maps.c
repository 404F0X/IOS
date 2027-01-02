/* Resume the live 8829C mapping and then the original CPU resource caller.
 * Reuse the established table and map algorithms on their existing frames. */
#include "sptm_entry_slot_cpu_map.c"
typedef struct {U stop,missing,width,reads,writes,actions,stage,returned;unsigned status;} ResumeResult;
static void first_mapping_tail(H*h){
 set(h,22,x(h,S(8832c),22)+0x4000);cmp(h,h->s->x[22],x(h,S(88330),25),64);
 while(!(h->s->nzcv&2)){
  set(h,0,x(h,S(88310),22));set(h,1,2);set(h,2,0);set(h,3,9);set(h,4,3);set(h,5,1);tables(h,S(88328),S(87de4));
  set(h,22,x(h,S(8832c),22)+0x4000);cmp(h,h->s->x[22],x(h,S(88330),25),64);
 }
 ld(h,S(88338),22,23,0x408,8);set(h,8,(U)(uint32_t)x(h,S(8833c),21)<<3);set(h,9,0x10003);set(h,8,(uint32_t)h->s->x[9]>>(h->s->x[8]&31));set(h,4,h->s->x[8]&0xff);
 set(h,0,x(h,S(88350),22));set(h,1,x(h,S(88354),20));set(h,2,x(h,S(88358),19));set(h,3,1);tables(h,S(88360),S(8810c));
 ld(h,S(88364),8,23,0x408,8);set(h,8,h->s->x[8]+x(h,S(88368),24));wr(h,S(8836c),h->s->x[23]+0x408,8,h->s->x[8]);set(h,8,S(a7000));ld(h,S(88374),9,8,0xe38,4);set(h,9,(uint32_t)(h->s->x[9]+x(h,S(88378),19)));wr(h,S(8837c),h->s->x[8]+0xe38,4,h->s->x[9]);set(h,0,x(h,S(88380),22));
 U local=sp(h,S(88384));lp(h,S(88384),local+0x60,29,30);lp(h,S(88388),local+0x50,20,19);lp(h,S(8838c),local+0x40,22,21);lp(h,S(88390),local+0x30,24,23);lp(h,S(88394),local+0x20,26,25);h->s->sp=local+0x70;
 U next=auth(h,18,S(8839c),UINT64_C(0xd65f0fff),x(h,S(8839c),30),h->s->sp);if(next!=S(730a8))boundary(h,next,next);h->r->mappings++;h->r->stop=next;
}
static void cpu_tail(H*h){
 wr(h,S(730a8),x(h,S(730a8),24)+0xde8,8,x(h,S(730a8),0));set(h,0,x(h,S(730ac),21));set(h,1,x(h,S(730b0),20));set(h,2,0);mapping(h,S(730b8));wr(h,S(730bc),x(h,S(730bc),24)+0xdf0,8,x(h,S(730bc),0));
 set(h,0,x(h,S(730c0),22));set(h,1,x(h,S(730c4),23));set(h,2,0);mapping(h,S(730cc));wr(h,S(730d0),x(h,S(730d0),24)+0xdf8,8,x(h,S(730d0),0));set(h,8,1);wr(h,S(730d8),x(h,S(730d8),26),1,h->s->x[8]);
 U local=sp(h,S(730dc));lp(h,S(730dc),local+0xb0,29,30);lp(h,S(730e0),local+0xa0,20,19);lp(h,S(730e4),local+0x90,22,21);lp(h,S(730e8),local+0x80,24,23);lp(h,S(730ec),local+0x70,26,25);lp(h,S(730f0),local+0x60,28,27);h->s->sp=local+0xc0;
 U next=auth(h,18,S(730f8),UINT64_C(0xd65f0fff),x(h,S(730f8),30),h->s->sp);if(next!=S(896b8))boundary(h,next,next);h->r->stop=next;
}
static void execute_mapping(H*h,U entry){
 if(setjmp(h->fault))return;
 if(entry==S(8832c))first_mapping_tail(h);else if(entry==S(730a8))cpu_tail(h);else boundary(h,entry,entry);
}
int vm_sptm_entry_slot_cpu_mapping_resume(const mapper_bus*b,U base,U entry,const sptm_boot_allocate_state*input,ResumeResult*r,sptm_boot_allocate_state*out){
 sptm_entry_slot_cpu_map_result result={0};*out=*input;H storage={.up=b,.base=base,.s=out,.r=&result};H*h=&storage;h->bus=(mapper_bus){h,proxy_read,proxy_physical,proxy_write,proxy_action};
 execute_mapping(h,entry);
 memset(r,0,sizeof(*r));r->stop=result.stop;r->missing=result.missing;r->width=result.width;r->reads=result.reads;r->writes=result.writes;r->actions=result.actions;r->stage=entry==S(8832c)?7:8;r->status=result.status;r->returned=result.status==0;return(int)r->status;
}
