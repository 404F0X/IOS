#ifndef VM_SPTM_SART_PARSE_H
#define VM_SPTM_SART_PARSE_H

#include "sptm_io_ranges.h"

/* T8132 caller after the actual sart-version store at7A680. Entry7A684
 * inherits the live7A5xx frame: X19=DT wrapper, X20=sart-ans node,
 * X22=record-global page, SP+18=property pointer output, SP+24=u32 length.
 * The actual record pointer is read through [X22+AB0]; +114 is already
 * produced by the caller. This component publishes the reg length at+120.
 *
 * The shared vm_sptm_io_property_state_reference executes726A0 on the same
 * Bus with its real LR, private stack, typed registers and PAC actions.
 * No DT lookup is reimplemented here. Default boundary0 stops pending at
 * BL7A6DC->8E674 with the real wrapper/bus address/u32 size arguments,
 * LR=7A6E0 and the unchanged enclosing caller frame.
 *
 * Optional entry7A6E0 accepts the REAL8E674 return and advances through
 * the second shared property lookup, then stops pending BL7A724->8D8F8.
 * Other entry/boundary PCs within implemented7A684..7A724 are supported;
 * a nonzero boundary stops BEFORE that instruction (status0). In
 * particular7A6A0/7A704 stop before726A0, and7A6A4/7A708 accept its real
 * return. No mapping, physical-device read or hardware action is invented.
 * The optional property-presence flag at base+589A8 is a real byte store.
 *
 * Results/counts retain the shared sptm_io_ranges_result contract:
 * status1/2=read/write,3=action,4=pending/unimplemented,5=unknown consumed
 * register (SP31/NZCV32). Nested errors export their exact live state,
 * pending call and all counts. Diagnostics stop before7A7AC/7A7B8/7A7DC.
 * source/source_bytes describe the successfully read reg property.
 * No enclosing function return or SIMD instruction is executed.
 * Link sptm_sart_parse.c with sptm_io_ranges.c and its existing dependencies.
 */
int vm_sptm_sart_parse_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word boundary,
    sptm_io_ranges_result *, sptm_boot_allocate_state *);

#endif
