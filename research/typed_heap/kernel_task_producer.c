/* Independent readable task_init entry dependency, before policy is known. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void *ctx;int (*read)(void *,U,U,unsigned,U *);
 int (*write)(void *,U,U,unsigned,U);} Environment;
int kernel_task_entry_policy(Environment *e) {
 U value;
 if(!e->read(e->ctx,UINT64_C(0xfffffe0008058f68),
    UINT64_C(0xfffffe000ab9a9b4),4,&value))return 0;
 /* Policy-dependent continuation has not been executed by this prefix. */
 return -2;
}
