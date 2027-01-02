/* Independent task policy consumption and public-source host preamble. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void *ctx;int (*read)(void *,U,U,unsigned,U *);
 int (*write)(void *,U,U,unsigned,U);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
int task_footprint_after_DT(Environment *e) {
 U raw,maximum;
 if(!e->read(e->ctx,K(8058f68),K(ab9a9b4),4,&raw))return 0;
 int64_t megabytes=(int32_t)raw;
 if(megabytes<50)return -2;
 if(!e->write(e->ctx,K(8059218),K(ab56968),8,(U)megabytes*1024*1024))return 0;
 if(!e->read(e->ctx,K(8059220),K(aba2ac0),8,&maximum))return 0;
 return -2; /* Warning calculation requires the actual native max_mem. */
}

#ifdef PUBLIC_REFERENCE_BUILD
/* PUBLIC_REFERENCE_PREAMBLE */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <setjmp.h>
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef struct {char name[32];uint32_t length;} DeviceTreeNodeProperty;
typedef struct {uint32_t nProperties,nChildren;} DeviceTreeNode;
typedef const DeviceTreeNode *RealDTEntry;
typedef const DeviceTreeNode *DTEntry;
typedef char DTEntryNameBuf[64];
enum {kSuccess=1,kError=-1,kDTMaxEntryNameLength=63,kDTPathNameSeparator='/'};
static int DTInitialized;
static RealDTEntry DTRootNode;
static vm_size_t DTSize;
static vm_offset_t DTEnd;
static void panic(const char *message,...) {(void)message;abort();}
#define os_add3_overflow(a,b,c,out) (__builtin_add_overflow((uintptr_t)(a),(uintptr_t)(b),(out)) || __builtin_add_overflow(*(out),(uintptr_t)(c),(out)))
#define ASSERT_IN_DT(p) assert_in_dt_region((vm_offset_t)DTRootNode,(vm_offset_t)DTEnd,(p))
#define ASSERT_HEADER_IN_DT_REGION(s,e,p,n) assert_in_dt_region((s),(e),(uint8_t const *)(p)+(n))
#define ASSERT_HEADER_IN_DT(p,n) ASSERT_IN_DT((uint8_t const *)(p)+(n))
#define next_prop(p) next_prop_region((vm_offset_t)DTRootNode,(vm_offset_t)DTEnd,(p))
int SecureDTGetProperty(const DTEntry,const char *,const void **,unsigned *);
#define __startup_func
struct startup_tunable_dt_spec {
 const char *dt_base,*dt_name;bool dt_chosen_override;
 const char *boot_arg_name;void *var_addr;int var_len;bool var_is_bool;
};
static jmp_buf override_boundary;
static int PE_parse_boot_argn(const char *name,void *target,int size) {
 (void)name;(void)target;(void)size;longjmp(override_boundary,1);
}
#endif
