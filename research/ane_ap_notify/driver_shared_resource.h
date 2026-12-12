#ifndef ANE_DRIVER_SHARED_RESOURCE_H
#define ANE_DRIVER_SHARED_RESOURCE_H
#include "mmu_runtime_service_table.h"

typedef int (*driver_shared_resource_pauth_fn)(void *,mapper_word pc,
    mapper_word instruction,mapper_word pointer,mapper_word modifier,
    mapper_word *result);
typedef struct {
    service_table_call function;
    mapper_word sp;
} driver_shared_resource_call;
typedef int (*driver_shared_resource_invoke_fn)(void *,
    const driver_shared_resource_call *,service_table_callee_result *);
typedef struct {
    mapper_word value,stop,missing,width,reads,writes,authentications,calls;
    mapper_word record,record_bytes;
    driver_shared_resource_call pending;
    unsigned status,returned;
} driver_shared_resource_result;

/* Full target VAs. Complete factory 8EA7410..8EA7A60; the real wrapper
 * constructor 8EA7A60..8EA7B0C and memcpy's actual72-byte path are included.
 * Accepted interior ABIs: 8EA74AC,8EA74DC,8EA7674,8EA77E8,8EA78A0,
 * 8EA7990,8EA79E4. Their live registers AND current function stack are inputs;
 * they are not an allocator/map return service or proof of the omitted prefix.
 * Full entry sp is incoming caller SP; interior sp is the already allocated
 * 0x100-byte frame. x29 and the saved caller frame must agree with original ABI.
 * callback receives actual call SP, all8 argument registers and defined mask.
 * Missing callbacks stop at actual callee; missing PAC stops at its instruction.
 * PAC is explicit: no address masking/re-signing or native-key defaults.
 * Status0 returned,1 missing read,2 missing write,3 missing PAC,4 callee/BRK.
 * C compares function-ABI output and persistent effects, not private stack Frame.
 */
int driver_shared_resource_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,
    driver_shared_resource_pauth_fn,driver_shared_resource_invoke_fn,void *,
    driver_shared_resource_result *);
#endif
