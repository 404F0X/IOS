/* Finite cache-hit typed zalloc -> vfs_context_create -> VNOP_IOCTL record.
 * Target10063.142.1 layout; public10063.141.1 algorithm. Services are strict
 * guest reads/writes; no filesystem or IOCTL response is supplied.
 */
#include <stdint.h>
#include <setjmp.h>
typedef uint64_t u64;
typedef int (*read_fn)(u64,unsigned,u64*);
typedef int (*write_fn)(u64,unsigned,u64);
struct api { read_fn read;write_fn write; };
static _Thread_local struct api *a;
static _Thread_local jmp_buf boundary;
static u64 get(u64 p,unsigned n){u64 x;if(a->read(p,n,&x))longjmp(boundary,1);return x;}
static void put(u64 p,unsigned n,u64 x){if(a->write(p,n,x))longjmp(boundary,1);}
/* Output is the actual context allocation; status1 denotes vnode-vector
 * availability boundary. A missing device vector cannot become an errno. */
int context_ioctl_prefix(struct api *api,u64 site,u64 thread,u64 vnode,
 u64 command,u64 data,u64 argument_record,u64 descriptor,u64 *context,u64 *result){
 a=api;if(setjmp(boundary))return 1;
 u64 cpu=get(thread+0x1a0,8);u64 cpu_id=(int16_t)get(cpu,2);
 u64 zone=get(site,8),stats=get(site+8,8)+(cpu_id<<14);
 if(!get(stats+0x1c,4))return 2;
 u64 cache=get(zone+0x40,8)+(cpu_id<<14);
 unsigned count=get(cache+4,2),size=get(zone+0x34,2);
 if(!count||size!=16)return 2;
 put(stats,8,get(stats,8)+size);
 put(cache+4,2,--count);
 u64 slot=get(cache+8,8)+count*8;
 u64 allocation=get(slot,8);put(slot,8,0);
 /* The target validates its clean magazine element before returning it. */
 if(get(allocation,8)||get(allocation+8,8))return 2;
 u64 current=get(thread+0x3e0,8);
 put(allocation,8,get(current,8));put(allocation+8,8,get(current+8,8));
 if(get(current+8,8))return 2; /* credential-reference path outside this case */
 *context=allocation;
 /* Actual VNOP_IOCTL wrapper's context-selected policy read. */
 u64 owner=get(allocation,8)&~1ULL;
 if(get((owner?owner:thread)+0x66a,1)&1)return 2;
 put(argument_record+0x20,8,0);
 put(argument_record,8,descriptor);put(argument_record+8,8,vnode);
 put(argument_record+0x10,8,command);put(argument_record+0x18,8,data);
 put(argument_record+0x20,4,0);put(argument_record+0x28,8,allocation);
 (void)get(vnode+0xd0,8); /* real missing device vnode operation vector */
 (void)result;return 2;
}
