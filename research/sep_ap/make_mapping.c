/* Source-backed override and base prefix. No VM mapping return is fabricated. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {
 void *ctx;
 int (*read)(void*,U,U,unsigned,U*);
 int (*write)(void*,U,U,unsigned,U);
 int (*auth)(void*,U,unsigned,U,U,U*);
 int (*call)(void*,U,U,unsigned,const U*,U*);
} Environment;
typedef struct {U x0,stop_pc;} Result;
#define K(x) (0xfffffe0000000000ULL+0x##x)
#define LOAD(pc,a,n,v) do {r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),a,n,&v))return 0;}while(0)
#define STORE(pc,a,n,v) do {r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),a,n,v))return 0;}while(0)

int sep_base_mapping_prefix(Environment*e,U map,U offset,Result*r)
{
 U constant,old,length,lock;
 LOAD(865c54c,K(700d918),8,constant);(void)constant;
 LOAD(865c55c,map+0x20,8,old);
 LOAD(865c564,map+0x30,8,length);(void)length;
 STORE(865c568,map+0x20,8,old+offset);
 LOAD(865c570,K(abf7e90),8,lock);(void)lock;
 r->stop_pc=K(865c574);return 2;
}

int sep_general_mapping(Environment*e,U descriptor,U owner,U task,U map,
                        U options,U offset,U length,Result*r)
{
 U flags,task_field,memref;
 LOAD(8661a2c,descriptor+0x22,1,flags);
 if(flags&2){
  LOAD(8661a34,descriptor+0x70,8,task_field);
  if(task_field){
   LOAD(8661a3c,descriptor+0x28,8,memref);
   if(!memref){
    if(!(options&(1ULL<<27))){
     U ignored;U args[]={K(70a659c)};r->stop_pc=K(8661ae0);
     if(!e->call(e->ctx,r->stop_pc,K(872d078),1,args,&ignored))return 0;
     return -1;
    }
    /* Stop before the stack out-pointer producer. Its memoryReferenceCreate,
       CAS and free continuation is not yet implemented by this readable C. */
    r->stop_pc=K(8661a6c);return 2;
   }
  }
 }
 (void)owner;(void)task;(void)length;
 return sep_base_mapping_prefix(e,map,offset,r);
}

int sep_memory_initialize(Environment*e,Result*r)
{
 U lock;
 LOAD(86685cc,K(abf7e90),8,lock);
 if(!lock){
  U ignored_group;
  LOAD(85edf38,K(aba20b8),8,ignored_group);
  /* Need the rest of this real allocator before publishing its return. */
  (void)ignored_group;r->stop_pc=K(85edf3c);return 2;
 }
 /* Existing-lock lifetime is not one of this prefix's checked inputs. */
 r->stop_pc=K(86685dc);return 2;
}
