/* Public kalloc_zones_init size/name prefix. No allocation result is supplied. */
#include <stdint.h>
#include <stdio.h>
size_t work_allocator_first_request(uint32_t sizes[22],char name[32],uint64_t request[3]){
    uint32_t size=32,step=16;sizes[0]=16;sizes[1]=32;
    for(unsigned i=0;i<10;i++){
        sizes[2+i*2]=size+step;sizes[3+i*2]=size+2*step;
        step*=2;size+=step;
    }
    size_t n=(size_t)snprintf(name,32,"%s.%u","kalloc",sizes[0]);
    request[0]=UINT64_C(0xfffffe000ab61000);request[1]=n+1;request[2]=0;
    return n;
}
typedef int(*write_fn)(uint64_t,const void*,uint64_t);
int work_allocator_prefix(write_fn write,uint64_t base,char name[32],uint64_t request[3]){
    uint32_t sizes[22];uint64_t max=0x8000;
    work_allocator_first_request(sizes,name,request);
    if(write(base+0xac14b20,&max,8))return -1;
    /* Actual STR D0 then10 STP W,W: little-endian ordered persistent bytes. */
    if(write(base+0xac14ab8,sizes,8))return -1;
    for(unsigned i=0;i<10;i++)if(write(base+0xac14ac0+8*i,sizes+2+2*i,8))return -1;
    return 0;
}
typedef int(*read_fn)(uint64_t,void*,uint64_t);
struct work_resource {uint64_t pc,address,bytes,preemption,ticket,head;};
int work_permanent_resource_prefix(read_fn read,write_fn write,uint64_t base,
    uint64_t thread,uint64_t zone,uint64_t size,uint64_t mask,struct work_resource*r){
    uint32_t preemption,ticket,head;uint64_t metadata;uint32_t used;
    *r=(struct work_resource){0};r->bytes=(size+mask)&~mask;
    if(read(thread+0x1a8,&preemption,4))return -1;
    preemption++;if(write(thread+0x1a8,&preemption,4))return -1;
    if(read(zone+0x80,&ticket,4))return -1;
    uint32_t next=ticket+0x1000000;if(write(zone+0x80,&next,4))return -1;
    r->preemption=preemption;r->ticket=next;
    if((ticket>>24)!=((ticket>>16)&255)){r->pc=base+0x8085330;return 1;}
    if(read(zone+0x9c,&head,4))return -1;
    r->head=head;if(!head){r->pc=base+0x80851a4;return 1;}
    if(read(base+0x79d3b18,&metadata,8))return -1;
    r->address=metadata+(uint64_t)head*16+4;
    if(read(r->address,&used,4)){r->pc=base+0x80851c4;return 1;}
    /* A different caller with live metadata must continue the real allocator,
     * rather than receiving a success value from this finite prefix model. */
    r->pc=base+0x80851c8;return 1;
}
