#include "mmu_runtime_worker_records.h"
#include <stdlib.h>
static _Thread_local mapper_word records_heap_pc;
#define runtime_heap_reference records_retained_heap_prefix
#define read(address,width) read((records_heap_pc=pc,(address)),width)
#define write(address,low,high,width) write((records_heap_pc=pc,(address)),low,high,width)
#include "mmu_runtime_heap.c"
#undef write
#undef read
#undef runtime_heap_reference
typedef struct {
    const mapper_bus *bus;worker_records_result *out;Heap heap;heap_result scratch;
    service_table_invoke_fn invoke;void *opaque;U packet[10];jmp_buf escape;
} Records;
static _Thread_local Records *records_active;
static void records_halt(Records *c,unsigned status,U pc,U missing,U width)
{c->out->status=status;c->out->stop=pc;c->out->missing=missing;c->out->width=width;longjmp(c->escape,1);}
static U records_read(Records *c,U pc,U address,unsigned width)
{
    U value=0;if(!c->bus||!c->bus->read||!c->bus->read(c->bus->opaque,pc,address,width,&value))
        records_halt(c,1,pc,address,width);
    c->out->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void records_write(Records *c,U pc,U address,U value,unsigned width)
{
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!c->bus||!c->bus->write||!c->bus->write(c->bus->opaque,pc,address,width,value))
        records_halt(c,2,pc,address,width);
    c->out->writes++;
}
/* The original LSE CAS has an observable read at the CAS PC as well as its
 * conditional store; a changed comparison is a real strict concurrency gap. */
static U records_take(Records *c,U lock)
{
    U owner=records_read(c,0x9bae4,0xd9e28,8),old=records_read(c,0x9bae8,lock,8),expected=old&3;
    if(old==expected){
        U observed=records_read(c,0x9baf8,lock,8);
        if(observed!=expected)records_halt(c,4,0x9bafc,observed,8);
        records_write(c,0x9baf8,lock,owner|expected,8);return 0;
    }
    if((records_read(c,0x9bb08,lock,8)&~UINT64_C(3))==owner)return 0x20002;
    records_halt(c,4,0xa5ae0,lock,8);return 0;
}
static void records_drop(Records *c,U lock,U token)
{
    if((unsigned)token)return;
    U old=records_read(c,0x9b964,lock,8),owner=records_read(c,0x9b96c,0xd9e28,8),next=old&2;
    if(old!=(owner|next))records_halt(c,4,0xa5954,lock,8);
    if(records_read(c,0x9b97c,lock,8)!=old)records_halt(c,4,0x9b980,lock,8);
    records_write(c,0x9b97c,lock,next,8);
}
static int records_backed(U address,unsigned width){(void)address;(void)width;return 1;}
static U records_heap_read(U address,unsigned width)
{return records_read(records_active,records_heap_pc,address,width);}
static void records_heap_write(U address,U low,U high,unsigned width)
{
    for(unsigned i=0;i<width;i+=8){unsigned n=width-i;if(n>8)n=8;
        records_write(records_active,records_heap_pc,address+i,i?high:low,n);}
}
static U records_malloc(Records *c,U request)
{
    Heap *h=&c->heap;int error=setjmp(h->escape);
    if(error)records_halt(c,error==100?1:4,c->scratch.stop,c->scratch.missing,c->scratch.missing_size);
    U guard=records_read(c,0x9f328,0xd9cb0,8),token=records_take(c,0x50ac70);
    U heap=records_read(c,0x9f33c,0x50ae20,8);if(!heap)records_halt(c,4,0x9f388,heap,0);
    if(records_read(c,0x9f360,0xd9cb0,8)!=guard)records_halt(c,4,0x9f428,0xd9cb0,8);
    heap=records_read(c,0x9f4bc,0x50ae20,8);U value=allocate(h,heap,request);
    records_drop(c,0x50ac70,token);c->out->allocations++;return value;
}
static void records_registry_add(Records *,unsigned,unsigned,U,U);
static void records_registry_init(Records *c)
{
    U token=records_take(c,0xda0e8);
    if(!(records_read(c,0xa02d4,0x50aaf0,1)&1)){
        records_write(c,0xa0300,0x50aaf0,1,1);
        records_registry_add(c,0x43737472,0x101,0xa085c,0xda098);
        records_registry_add(c,0x43766572,0x200,0xa0a44,0);
        records_registry_add(c,0x4374696d,0x100,0xa0aac,0);
        records_registry_add(c,0x43726738,0x401,0xa0988,0);
        records_registry_add(c,0x43637374,0x400,0xa08b4,0);
    }
    records_drop(c,0xda0e8,token);
}
static void records_registry_add(Records *c,unsigned tag,unsigned flags,U callback,U argument)
{
    if(!callback){c->out->value=0x80000001;return;}
    U node=records_malloc(c,40);if(!node)records_halt(c,4,0xa02b0,0xa51f4,0);
    c->out->node=node;
    records_write(c,0xa025c,node,(U)tag|((U)flags<<32),8);
    records_write(c,0xa0260,node+8,callback,8);records_write(c,0xa0260,node+16,argument,8);
    records_registry_init(c);U token=records_take(c,0xda0e8),tail=records_read(c,0xa0278,0xda068,8);
    records_write(c,0xa0288,node+24,0,8);records_write(c,0xa028c,node+32,tail,8);
    records_write(c,0xa0290,tail,node,8);records_write(c,0xa0294,0xda068,node+24,8);
    records_drop(c,0xda0e8,token);c->out->value=0;
}
/* A1ECC's real empty transport path. It acquires both locks and reads the
 * actual channel, rather than substituting its current failure return. */
static U records_send(Records *c,U record)
{
    U type=records_read(c,0x9edc0,record+0x2c,4);
    if(type==1){
        c->packet[4]=records_read(c,0x9ede0,record+0x20,8);c->packet[5]=records_read(c,0x9ede0,record+0x28,8);
        c->packet[6]=records_read(c,0x9ede4,record+0x30,8);c->packet[7]=records_read(c,0x9ede4,record+0x38,8);
        c->packet[0]=records_read(c,0x9ede8,record,8);c->packet[1]=records_read(c,0x9ede8,record+8,8);
        c->packet[2]=records_read(c,0x9edf0,record+0x10,8);c->packet[3]=records_read(c,0x9edf0,record+0x18,8);
        c->packet[5]=(c->packet[5]&UINT64_C(0xffffffff00000000))|1;
        c->packet[8]=0x58;c->packet[9]=c->packet[6];
    }else if(type==2||type==3){
        U base=type==2?0x9ee50:0x9ee1c;
        c->packet[4]=records_read(c,base,record+0x20,8);c->packet[5]=records_read(c,base,record+0x28,8);
        if(type==3){c->packet[6]=records_read(c,0x9ee20,record+0x30,8);c->packet[7]=records_read(c,0x9ee20,record+0x38,8);}
        base=type==2?0x9ee64:0x9ee28;c->packet[0]=records_read(c,base,record,8);c->packet[1]=records_read(c,base,record+8,8);
        base=type==2?0x9ee70:0x9ee38;c->packet[2]=records_read(c,base,record+0x10,8);c->packet[3]=records_read(c,base,record+0x18,8);
        if(type==2){c->packet[6]=records_read(c,0x9ee74,record+0x30,8);c->packet[7]=records_read(c,0x9ee74,record+0x38,8);}
        c->packet[8]=(U)(unsigned)c->packet[5]*(type==2?24:16)+0x50;c->packet[9]=c->packet[6];
    }else return record;
    (void)records_take(c,0x50ad08);
    U depth=records_read(c,0x9df14,0x50ad10,4);records_write(c,0x9df20,0x50ad10,(unsigned)(depth+1),4);
    U channel=records_read(c,0xa1f00,0xda108,8),position=records_read(c,0xa1f04,0xda118,8);
    (void)position;(void)channel;(void)records_take(c,0xda160);
    channel=records_read(c,0xa1f34,0xda108,8);
    if(channel)records_halt(c,4,0xa1f3c,channel,0);
    U result=UINT32_C(0x80000007);records_drop(c,0xda160,0);
    depth=records_read(c,0x9df28,0x50ad10,4);depth=(unsigned)(depth-1);
    records_write(c,0x9df30,0x50ad10,depth,4);if(!depth)records_drop(c,0x50ad08,0);
    c->out->sends++;c->out->channel_failures++;return result;
}
static void records_log(Records *c,U tag,unsigned index,U text,U callpc)
{
    (void)index;(void)text;(void)tag;
    U guard=records_read(c,0xa22e8,0xd9cb0,8),token=records_take(c,0xda160);
    U channel=records_read(c,0xa2308,0xda108,8);
    if(channel)records_halt(c,4,0xa2314,channel,0);
    if(records_read(c,0xa24c0,0xd9cb0,8)!=guard)records_halt(c,4,0xa24f8,0x93528,0);
    records_drop(c,0xda160,token);c->out->logs++;(void)callpc;
}
int runtime_worker_records_reference(const mapper_bus *bus,U receiver,U old_state,U new_state,U notify,
    U caller_return,U daif,service_table_invoke_fn invoke,void *opaque,worker_records_result *out)
{
    memset(out,0,sizeof(*out));out->daif=daif;Records *c=calloc(1,sizeof(*c));
    if(!c){out->status=4;out->stop=0x9ec3c;return 4;}
    c->bus=bus;c->out=out;c->invoke=invoke;c->opaque=opaque;c->heap.read=records_heap_read;
    c->heap.write=records_heap_write;c->heap.backed=records_backed;c->heap.out=&c->scratch;
    Records *previous=records_active;records_active=c;
    if(!setjmp(c->escape)){
        out->value=receiver;(void)notify;
        if((unsigned)new_state==0x21&&(unsigned)old_state<=0x20&&
            ((UINT64_C(1)<<(old_state&63))&UINT64_C(0x10000001f))){
            for(U offset=0;offset<0x320;offset+=0x50){
                U entry=0xda248+offset,type=records_read(c,0x9ec8c,entry+0x324,4);
                if(type!=1&&!records_read(c,0x9ec98,entry+0x320,4)){
                    U count=records_read(c,0x9eca0,receiver+0x60,4);records_write(c,0x9eca4,entry+0x320,count,4);
                }
                out->value=records_send(c,entry+0x2f8);out->records++;
            }
            unsigned count=(unsigned)records_read(c,0x9ecbc,receiver+0x60,4);
            records_log(c,UINT64_C(0x525453544b550000),count-1,0xcd94f,0x9ece4);
            count=(unsigned)records_read(c,0x9ece8,receiver+0x60,4);
            records_log(c,UINT64_C(0x525453544b410000),count-1,0xcd94f,0x9ed00);
            U features=records_read(c,0x9ed0c,0xb0380,4);
            const U records[2]={0xda288,0xda2d8};
            for(unsigned i=0;i<2;i++)if(features&(2u<<i)){
                U record=records[i];count=(unsigned)records_read(c,i?0x9ed54:0x9ed18,receiver+0x60,4);
                records_write(c,0xa588c,record+0x28,count,4);
                (void)records_send(c,record);
                count=(unsigned)records_read(c,0xa56ec,receiver+0x60,4);U tag=records_read(c,0xa56f0,record,8);
                records_log(c,tag,count-2,0xcd953,i?0x9ed70:0x9ed34);
                count=(unsigned)records_read(c,0xa56ec,receiver+0x60,4);tag=records_read(c,0xa56f0,record,8);
                records_log(c,tag,count-1,0xcd94f,i?0x9ed84:0x9ed48);
            }
            records_registry_add(c,0x43737461,0x100,0x9eec4,0);
        }
        out->returned=1;out->stop=caller_return;
    }
    records_active=previous;free(c);return out->status;
}
