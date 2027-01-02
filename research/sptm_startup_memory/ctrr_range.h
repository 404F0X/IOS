#ifndef SPTM_CTRR_RANGE_H
#define SPTM_CTRR_RANGE_H
#include <stdint.h>
struct ctrr_services {void*context;
 int(*read)(void*,uint64_t,unsigned,uint64_t*);
 int(*write)(void*,uint64_t,uint64_t);
 int(*reg_write)(void*,uint64_t,uint64_t);
};
struct ctrr_result {uint64_t stop,origin,property,detail,producer_entered,fields_written,arguments[12];};
int sptm_ctrr_gather(const struct ctrr_services*,uint64_t,struct ctrr_result*);
int sptm_ctrr_publish(const struct ctrr_services*,uint64_t,const uint64_t[12],struct ctrr_result*);
#endif
