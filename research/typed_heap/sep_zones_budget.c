/* create_zones_fixed reaches the policy read after accepting an explicit
 * method-ABI software stack protector value; no policy value is invented. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
int sep_zones_budget(Environment*e){
 U guard,policy;
 if(!e->read(e->ctx,K(872e06c),K(ab4d000),8,&guard))return 0;
 /* Local arrays are zeroed on the original stack; persistent state is
  * untouched before the tunable-backed zone budget is read. */
 if(!e->read(e->ctx,K(872e094),K(79d1a22),2,&policy))return 0;
 (void)guard;(void)policy;return -2;
}
