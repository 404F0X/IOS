#include <stdint.h>
typedef uint64_t U;
typedef int (*Read)(void *,U,U,unsigned,U *);
typedef int (*Write)(void *,U,U,unsigned,U);
typedef int (*Arch)(void *,U,unsigned,U,U,U *);
typedef struct {void *ctx;Read read;Write write;Arch arch;} Environment;
typedef struct {U stop_pc,call_pc,completed;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define R(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define W(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define A(pc,k,p,m,v) do{r->stop_pc=K(pc);if(!e->arch(e->ctx,K(pc),(k),(p),(m),&(v)))return 0;}while(0)
static U blend(U address,unsigned diversity){return(address&UINT64_C(0xffffffffffff))|((U)diversity<<48);}
static int service(Result *r,U target,U call_pc){r->stop_pc=target;r->call_pc=call_pc;return 0;}

/* Actual _init -> AppleSEPEndpoint::initWithOptions -> superclass init.
 * The unknown superclass/typed resource service stops before _init's +a90
 * zero-store or any global endpoint-object publication. */
int sep_discovery_init_prefix(Environment *e,U object,U manager,Result *r){
    U raw,callback,target,base;
    (void)object;(void)manager;
    r->completed=0;r->call_pc=0;
    R(94f683c,K(7cf9a20),8,raw);
    A(94f684c,3,K(94f6884),0x1810,callback);
    A(94f6868,1,raw,blend(K(7cf9a20),0xd632),target);
    if(target!=K(95018dc))return service(r,target,K(94f6868));
    R(9501908,K(7cf7008),8,base);
    R(950190c,base+0xf0,8,raw);
    A(9501918,1,raw,blend(base+0xf0,0xd632),target);
    return service(r,target,K(9501918));
}

/* Readable persistent semantics of the complete target 94f6884 function and
 * reached getWorkLoop/inGate/_exposeNub/create prefixes. Original prologue,
 * epilogue and caller-saved GPR details are checked by the executable word map
 * against original A64; this C interface intentionally models persistent RAM.
 * A callback failure stops before the following read, write or publication. */
int sep_discovery_message(Environment *e,U object,U message,Result *r){
    U raw,table,target,workloop,gate,owner,thread,value,endpoint,name,count;
    U endpoint_row=0,name_row=0,row=0,remaining,cursor,observed;
    r->completed=0;r->call_pc=0;
    if(!message)return service(r,K(952b8fc),K(94f6b04));
    R(94f68a4,object,8,raw);
    A(94f68b0,0,raw,blend(object,0xcda1),table);
    U slot=table+0xc8;
    R(94f68b4,slot,8,raw);
    A(94f68c4,1,raw,blend(slot,0xa1db),target);
    if(target!=K(8649000))return service(r,target,K(94f68c4));
    R(8649004,object+0x30,8,workloop);
    R(94f68c8,workloop,8,raw);
    A(94f68d4,0,raw,blend(workloop,0xcda1),table);
    slot=table+0x98;
    R(94f68d8,slot,8,raw);
    A(94f68e8,1,raw,blend(slot,0x0f09),target);
    if(target!=K(8647608))return service(r,target,K(94f68e8));
    R(864760c,workloop+0x10,8,gate);
    R(8647610,gate+0x18,8,owner);
    A(8647614,2,0,0,thread);
    if(owner!=thread)return service(r,K(952bbf4),K(94f6b08));
    R(94f68f0,message,1,value);
    if(value!=0xfd)return service(r,K(952bba8),K(94f6b0c));
    R(94f68fc,message+2,1,value);
    if(value==1){
        R(94f69a4,message+3,1,endpoint);
        R(94f69a8,object+0xa90,8,count);
        if(count){
            cursor=object+0xb2;remaining=count;
            do{
                R(94f69b4,cursor-4,1,observed);
                if(observed==endpoint){row=cursor;break;}
                cursor+=10;
            }while(--remaining);
        }
        if(!row)return service(r,K(872d078),K(94f69e8));
        R(94f6a0c,row-9,1,observed);
        if(observed){
            const U row_pc[4]={K(94f6a14),K(94f6a24),K(94f6a34),K(94f6a44)};
            const U msg_pc[4]={K(94f6a18),K(94f6a28),K(94f6a38),K(94f6a48)};
            const U assert_pc[4]={K(94f6b14),K(94f6b18),K(94f6b1c),K(94f6b20)};
            const U assertions[4]={K(952bb5c),K(952bb10),K(952bac4),K(952ba78)};
            for(unsigned n=0;n<4;n++){
                r->stop_pc=row_pc[n];if(!e->read(e->ctx,row_pc[n],row-3+n,1,&observed))return 0;
                r->stop_pc=msg_pc[n];if(!e->read(e->ctx,msg_pc[n],message+4+n,1,&value))return 0;
                if(observed!=value)return service(r,assertions[n],assert_pc[n]);
            }
            R(94f6a54,row-8,4,name);
            return service(r,K(85ed788),K(94f6a78));
        }
        W(94f6a84,row-9,1,1);
        R(94f6a88,message+4,1,value);W(94f6a90,row-3,1,value);
        R(94f6a94,message+5,1,value);W(94f6a98,row-2,1,value);
        R(94f6a9c,message+6,1,value);W(94f6aa0,row-1,1,value);
        R(94f6aa4,message+7,1,value);W(94f6aa8,row,1,value);
        /* Tail branch to _exposeNub, then its real service factory. No
         * allocation or registerService result is invented here. */
        R(94f6ba0,object+0x70,8,value);
        return service(r,K(8581240),K(94f6078));
    }
    if(value){
        R(94f69ec,message,8,observed);
        return service(r,K(85ed788),K(94f6a78));
    }
    R(94f690c,message+3,1,endpoint);
    R(94f6910,message+4,4,name);
    R(94f6914,object+0xa90,8,count);
    if(count){
        remaining=count;cursor=object+0xa9;
        do{
            R(94f6928,cursor+5,1,observed);
            if(observed==endpoint){endpoint_row=cursor;break;}
            cursor+=10;
        }while(--remaining);
        remaining=count;cursor=object+0xa9;
        do{
            R(94f6948,cursor+1,4,observed);
            if(observed==name){name_row=cursor;break;}
            cursor+=10;
        }while(--remaining);
        if(endpoint_row!=name_row)return service(r,K(952ba2c),K(94f6b10));
        if(endpoint_row){
            R(94f6970,endpoint_row+1,4,observed);
            if(observed!=name)return service(r,K(952b9e0),K(94f6b24));
            R(94f697c,endpoint_row+5,1,observed);
            if(observed!=endpoint)return service(r,K(952b994),K(94f6b28));
            return service(r,K(85ed788),K(94f6a78));
        }
        if(count>=253)return service(r,K(952b948),K(94f6b2c));
    }
    row=object+count*10;
    W(94f6ae0,row+0xa9,1,0);
    W(94f6ae4,row+0xaa,4,name);
    W(94f6ae8,row+0xae,1,endpoint);
    W(94f6af0,object+0xa90,8,count+1);
    r->stop_pc=K(94f6b00);r->completed=1;return 1;
}
