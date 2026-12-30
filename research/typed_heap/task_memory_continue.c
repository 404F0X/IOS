/* Handwritten semantic projection of task_init's memory-warning continuation.
 * Source 21G93 8059220..805925C, 8058F8C..8058F98, then the ordinary
 * proc_init_cpumon_params entry's first external BootArgs read at 8068D00.
 * Nested frame stores and registers are checked by the original/lift pair. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void*ctx;int(*read)(void*,U,U,unsigned,U*);
    int(*write)(void*,U,U,unsigned,U);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
int task_memory_continue_warning(Environment*e,int32_t megabytes,uint32_t*level){
    U maximum,bootargs;
    if(!e||!level||megabytes<=0)return -1;
    if(!e->read(e->ctx,K(8059220),K(aba2ac0),8,&maximum))return 0;
    int32_t subtract=maximum>>30?10000:5000;
    uint32_t result=80;
    if(megabytes>(maximum>>30?100:50)){
        /* The target uses MADD/SDIV W registers, including 32-bit wrapping. */
        uint32_t raw=(uint32_t)megabytes*UINT32_C(100)-(uint32_t)subtract;
        int64_t dividend=raw<=INT32_MAX?(int64_t)raw:(int64_t)raw-INT64_C(0x100000000);
        uint32_t quotient=(uint32_t)(dividend/megabytes);
        if(quotient>79)result=quotient;
    }
    *level=result;
    if(!e->write(e->ctx,K(8058f94),K(ab56970),4,result))return 0;
    if(!e->read(e->ctx,K(8068d00),K(7ad5568),8,&bootargs))return 0;
    return 1; /* BootArgs is the next dependency; its parsing is outside scope. */
}
