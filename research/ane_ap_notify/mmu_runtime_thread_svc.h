#ifndef ANE_MMU_RUNTIME_THREAD_SVC_H
#define ANE_MMU_RUNTIME_THREAD_SVC_H
#include "mmu_runtime_device_mapper.h"
enum { SVC_CURRENTEL,SVC_SPSEL,SVC_DAIF,SVC_SP_EL0,SVC_SP_EL1,SVC_VBAR,
       SVC_ELR,SVC_SPSR,SVC_ESR,SVC_FAR,SVC_TPIDRRO,SVC_CPACR,SVC_FPSR,SVC_FPCR,SVC_BANKS };
#define SVC_PROFILE_EL1T_NO_ROUTING 1u
typedef struct {
    mapper_word x[31],sp,pc,nzcv;
    unsigned char q[512];
} thread_svc_frame;
typedef struct {mapper_word values[SVC_BANKS],known;} thread_svc_bank;
typedef struct {
    thread_svc_frame frame;thread_svc_bank bank;
    mapper_word stop,missing,width;
    unsigned status,completed;
} thread_svc_transition_result;
/* Atomic SVC0 transition. Bank presence is explicit; unknown FAR stays unknown.
 * Reuses bootstrap_svc_reference arithmetic, with current-input validation.
 * status3=missing bank,4=unsupported profile/regime. Failure changes no input. */
int runtime_thread_svc_transition(const thread_svc_frame *,const thread_svc_bank *,
    unsigned profile,mapper_word word,thread_svc_transition_result *);
/* Atomic exact A64 ERET, bounded EL1h->EL1t. Before Frame/known banks only;
 * preserves all GPR/SIMD, FAR unknownness and non-transition bank entries. */
int runtime_thread_eret_transition(const thread_svc_frame *,const thread_svc_bank *,
    unsigned profile,mapper_word word,thread_svc_transition_result *);
typedef struct {
    thread_svc_frame frame;
    mapper_word context,mode,exception_class,stop,missing,width,reads,writes,actions;
    unsigned status,context_complete;
} thread_svc_context_result;
/* Actual92800..9284C then92BCC context save through92C70. Entry92804 also
 * resumes the saved original Frame after its completed SUB SP, without rerun.
 * Entry92C20 resumes the actual saved FPSR boundary with live X0/X4/X19/X20;
 * it saves only FP/SIMD, preserving the earlier280 bytes and reserved tail.
 * Uses current Bus
 * loads/stores and MAPPER_MRS/raw original instruction only. Missing FPSR at
 *92C20 preserves all earlier GPR/system writes; no bank is supplied by C.
 * On complete context return frame.pc=92C70 before scheduler dispatch. */
int runtime_thread_svc_context(const mapper_bus *,const thread_svc_frame *,
    thread_svc_context_result *);
#endif
