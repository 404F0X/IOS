/* Independent readable routing of m1n1's saved virtual EL2 ERET branch. */
#include <stdint.h>
typedef struct { uint64_t pc, sp, pstate, bank; } Result;
/* Return 2: cL4 context required; 3: user translation required; 1: rejected. */
int sptm_eret(uint64_t saved, uint64_t target, uint64_t sp0, uint64_t sp1,
              int locked, int was_user, Result *out)
{
    unsigned mode = saved & 31;
    if (mode != 0 && mode != 4 && mode != 5 && mode != 8 && mode != 9) return 1;
    int user = mode == 0;
    if (user != was_user && !locked) return 1;
    if (mode == 4 || mode == 5) return locked ? 2 : 1;
    if (user || was_user) return 3;
    if (target & 3) return 1;
    uint64_t sp = mode == 8 ? sp0 : sp1;
    if (sp & 15) return 1;
    *out = (Result){target, sp, (saved & ~UINT64_C(31)) | (mode == 8 ? 4 : 5), mode & 1};
    return 0;
}
