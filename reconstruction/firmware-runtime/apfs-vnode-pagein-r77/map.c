#include "map.h"

#include <setjmp.h>
#include <string.h>
#define B 0xfffffe0000000000ULL
#define STACK 0x7ff000000000ULL
#define EXIT 0x7feffffffff0ULL
typedef uint64_t U;static _Thread_local U r77_pc,r77_step,r77_fault,r77_boundary;U r77_current_pc(void){return r77_pc;}U r77_current_step(void){return r77_step;}void r77_set_fault(U a){r77_fault=a;}void r77_set_boundary(U a){r77_boundary=a;}
typedef struct {r32_environment *env;r33_arch callback;U x[31],sp,pc,nzcv,error,detail;unsigned char q[32][16];jmp_buf escape;} Machine;

_Noreturn static void stop(Machine*s,U error,U detail){s->error=error;s->detail=detail;longjmp(s->escape,1);}
static void readmem(Machine*s,U a,void*v,unsigned n){r77_fault=a;if(!s->env->read(s->env->ctx,a,v,n))stop(s,1,r77_fault);}
static void writemem(Machine*s,U a,const void*v,unsigned n){r77_fault=a;if(!s->env->write(s->env->ctx,a,v,n))stop(s,1,r77_fault);}
static U load(Machine*s,U a,unsigned n){U v=0;readmem(s,a,&v,n);return v;}
static void store(Machine*s,U a,U v,unsigned n){writemem(s,a,&v,n);}
static void event(Machine*s,U kind,U encoding,U address,U expected,U desired,U observed){r32_event e={s->pc,kind,encoding,address,expected,desired,observed};if(!s->env->event||!s->env->event(s->env->ctx,&e))stop(s,6,s->pc);}
static U archop(Machine*s,unsigned word,U a,U b){U result;if(!s->callback||!s->callback(s->env->ctx,s->pc,word,a,b,&result))stop(s,3,word);event(s,3,word,0,a,b,result);return result;}
static U atomic(Machine*s,U a,U expected,U desired,unsigned width,int add){if(s->env->atomic_observe&&!s->env->atomic_observe(s->env->ctx,s->pc,a,width))stop(s,7,a);U mask=width==8?~0ULL:(1ULL<<(8*width))-1;U old=load(s,a,width);if(add)store(s,a,(add==2?(old|expected):(old+expected))&mask,width);else if(old==(expected&mask))store(s,a,desired,width);event(s,add==2?6:add?5:4,width,a,expected,desired,old);return old;}
static void flags(Machine*s,U a,U b,U c,unsigned bits,int sub,int logic){U mask=bits==64?~0ULL:0xffffffffULL,sign=1ULL<<(bits-1);a&=mask;b&=mask;c&=mask;unsigned n=!!(c&sign),z=!c,carry=0,overflow=0;if(!logic){carry=sub?a>=b:c<a;overflow=!!(((sub?(a^b):~(a^b))&(a^c))&sign);}s->nzcv=n*8+z*4+carry*2+overflow;}
static int cond(Machine*s,unsigned cc){unsigned n=(s->nzcv>>3)&1,z=(s->nzcv>>2)&1,c=(s->nzcv>>1)&1,v=s->nzcv&1;switch(cc){case 1:return z;case 2:return !z;case 3:return c;case 4:return !c;case 5:return n;case 6:return !n;case 7:return v;case 8:return !v;case 9:return c&&!z;case 10:return !c||z;case 11:return n==v;case 12:return n!=v;case 13:return !z&&n==v;case 14:return z||n!=v;case 15:case 16:return 1;default:stop(s,9,cc);return 0;}}
int reason3_run(r32_environment*env,r33_arch callback,r33_state*out){Machine m={0},*s=&m;s->env=env;memcpy(s->x,out->x,sizeof(s->x));memcpy(s->q,out->q,sizeof(s->q));s->sp=out->sp;s->pc=out->pc;s->nzcv=out->nzcv;s->callback=callback;int rc=setjmp(s->escape);if(!rc){for(U step=0;;step++){r77_pc=s->pc;r77_step=step;if(r77_boundary&&s->pc==r77_boundary)break;if(step==100000)stop(s,8,s->pc);if(s->pc==B+0x8198414||s->pc==B+0xa714c60||s->pc==0x10000)break;U a,b,c;switch(s->pc){
#include "lifted.inc"
default:stop(s,2,s->pc);
}s->pc+=4;}}memcpy(out->x,s->x,sizeof(s->x));memcpy(out->q,s->q,sizeof(s->q));out->sp=s->sp;out->pc=s->pc;out->nzcv=s->nzcv;out->error=s->error;out->detail=s->detail;return rc?-1:0;}

