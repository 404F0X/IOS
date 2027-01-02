#include <stdint.h>

/* The callback ABI keeps architecture storage/faults separate from RAM. */
struct return_services {
    void *context;
    int (*read)(void *,uint64_t,uint64_t *);
    int (*write_register)(void *,unsigned,uint64_t);
};

/* Register numbers: 0=SPSR_GL1, 1=SP_EL0, 2=ELR_GL1. */
int sptm_return_registers(const struct return_services *s,uint64_t x[31]) {
    int rc=s->write_register(s->context,0,x[10]);
    if(rc)return rc;
    uint64_t next_x10,next_x11;
    rc=s->read(s->context,x[9]+0xa0,&next_x10);
    if(rc)return rc;
    rc=s->read(s->context,x[9]+0xa8,&next_x11);
    if(rc)return rc;
    x[10]=next_x10;x[11]=next_x11;
    rc=s->write_register(s->context,1,x[10]);
    if(rc)return rc;
    return s->write_register(s->context,2,x[11]);
}
