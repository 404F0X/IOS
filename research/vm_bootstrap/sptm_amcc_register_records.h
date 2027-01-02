#ifndef VM_SPTM_AMCC_REGISTER_RECORDS_H
#define VM_SPTM_AMCC_REGISTER_RECORDS_H
#include "sptm_boot_region_transition.h"

/* Every service executes on this actor's live Bus, SP, CPU and keys, returns
 * through its input X30, or preserves its deepest strict result/live frame.
 * NULL always records the actual pending call; it never supplies a value. */
typedef struct {
    sptm_boot_region_service_fn lookup;          /* actual72440 */
    sptm_boot_region_service_fn property;        /* actual726A0 */
    sptm_boot_region_service_fn register_record; /* actual78CE4 */
    sptm_boot_region_service_fn format;          /* actual6CEF0 */
} sptm_amcc_register_services;

/* Actual78CE4..78EDC. X0=node,X1=record,X2=property-name prefix,
 * W3=required-offset,W4=read-value. Writes uint32 offset/mask/value at0/4/8.
 * Missing optional offset returns without changing any old record bytes.
 * Property lengths must be4; missing required fields and bad lengths retain
 * the original94A44 diagnostic call. Actual7906C..790A4 formats the three
 * names through6CEF0 using the original "%s-reg-*" strings and own va_list.
 * The default entry supplies no services; the extension accepts the set.
 */
int vm_sptm_register_record_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);
int vm_sptm_register_record_with_services_reference(const mapper_bus *,
    mapper_word base, const sptm_boot_allocate_state *,
    const sptm_amcc_register_services *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

/* Actual78EE0..79068, ending before the separate7906C format wrapper.
 * X0=parent node,X1=record,X2=child name. Reads the real
 * child via72440, a4-byte page-size-shift, then five actual78CE4 calls for
 * lower-limit/upper-limit/lock/enable/write-disable at record+4/+10/+34/
 * +1C/+28 (hex), respectively; page-size-shift is record+0. The final call is a
 * tail B after AUTIBSP7900C; success is only its actual input-LR return.
 * No instruction from the next function790A8 is included.
 */
int vm_sptm_amcc_ctrr_record_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);
int vm_sptm_amcc_ctrr_record_with_services_reference(const mapper_bus *,
    mapper_word base, const sptm_boot_allocate_state *,
    const sptm_amcc_register_services *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

/* PAC17/RETAB18/AUTIBSP22: operand=LR,*value=SP in/signed or authenticated
 * LR/return PC out. Only actual own-prologue spill tags can restore known
 * registers. Status1/2=access,3=action,4=pending/uncovered,5=unknown input.
 * Services accumulate all successful accesses and attempted actions. Raw
 * opaque spills preserve values and tags. MOVI0 and STP Q0 have exact zero
 * Bus stores; this API exports no SIMD bank and consumes no input vectors.
 * Default APIs have the boot_region_service_fn signature and no link-time
 * dependency on any helper implementation. */
#endif
