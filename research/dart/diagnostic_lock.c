/* Independent behavior for the diagnostic recovery command (TLB_OP=0x400).
 * The hardware status is an input. A write never invents a completion read.
 * Context/CPU metadata is stable, and operations are serialized in this ABI.
 */
#include <stdint.h>
#include <string.h>
enum { NEED_CPU=1,NEED_STATUS=2,NEED_POSTWRITE=3,NEED_TIMER=4,
       RETURNED=5,OWNER_CONFLICT=6 };
enum { READ_OP=1,WRITE_OP=2,BARRIER=3,FEATURE=4 };
struct input { uint32_t cpu_known,cpu_id,resume_at_poll,status_known;
               uint32_t status[3]; uint64_t features; };
struct event {uint32_t kind,instance;uint64_t value;};
struct result {uint32_t status,count,return_x0;struct event events[32];};
static uint16_t get16(uint8_t *c,unsigned o){uint16_t v;memcpy(&v,c+o,2);return v;}
static uint32_t get32(uint8_t *c,unsigned o){uint32_t v;memcpy(&v,c+o,4);return v;}
static void put16(uint8_t *c,unsigned o,uint16_t v){memcpy(c+o,&v,2);}
static void emit(struct result*r,unsigned k,unsigned i,uint64_t v){r->events[r->count++]=(struct event){k,i,v};}
void diagnostic_recovery(uint8_t context[4096],const struct input *s,struct result *r) {
 memset(r,0,sizeof(*r));
 if(!s->resume_at_poll) {
  if(!s->cpu_known){r->status=NEED_CPU;return;}
  if(context[0xa47]){r->status=OWNER_CONFLICT;return;}
  context[0xa47]=(uint8_t)(1|(s->cpu_id<<1));
  if(context[0xa48]==2) {
   context[0xa47]=0;r->return_x0=1;r->status=RETURNED;return;
  }
  put16(context,0xa8c,get16(context,0xa8c)|1);
  const uint64_t command[3]={0,0,UINT64_C(0x40000000000)};
  memcpy(context+0xa5c,command,24);
  context[0xa4a]=1;
 }
 uint32_t n=get32(context,0xa2c);
 for(uint32_t i=0;i<n;i++) {
  if(!(s->status_known&(1u<<i))){r->status=NEED_STATUS;return;}
  emit(r,READ_OP,i,s->status[i]);
  if(s->status[i]&0x80000000u) {
   emit(r,BARRIER,0,0);r->status=NEED_TIMER;return;
  }
 }
 /* The queued command is the real request emitted by 7aa9c, slot zero.
  * All three contexts are already idle on entry to this issuance. */
 put16(context,0xa8c,get16(context,0xa8c)&~1u);
 for(uint32_t i=0;i<n;i++) {
  emit(r,WRITE_OP,i,0x400);emit(r,BARRIER,0,0);emit(r,FEATURE,0,s->features);
 }
 put16(context,0xa8e,get16(context,0xa8e)|1);
 {const uint32_t index=0;memcpy(context+0xa90,&index,4);}
 context[0xa4a]=0; /* scheduler releases its lock and returns zero */
 context[0xa4a]=1; /* outer loop naturally calls scheduler again */
 r->status=NEED_POSTWRITE;
}
