/* Readable finite prefix of target 89602a8; callbacks carry all memory/PAC. */
#include <stdint.h>
typedef uint64_t U;
typedef struct { U x[31], sp, pc, nzcv, retired; } Frame;
typedef int (*Read)(U pc,U address,unsigned width,U *out);
typedef int (*Write)(U pc,U address,unsigned width,U value);
typedef int (*Sign)(U pointer,U modifier,U *out);
#define B UINT64_C(0xfffffe0000000000)

int avd_copy_prefix(Frame *f, Read read, Write write, Sign sign) {
    U v;
    for (;;) {
        switch (f->pc - B) {
        case 0x89602a8:
            if (!sign(f->x[30],f->sp,&v)) return 0;
            f->x[30]=v; break;
        case 0x89602ac: f->sp-=64; break;
        case 0x89602b0:
            if (!write(f->pc,f->sp+16,8,f->x[22])) return 0;
            if (!write(f->pc,f->sp+24,8,f->x[21])) return 0;
            break;
        case 0x89602b4:
            if (!write(f->pc,f->sp+32,8,f->x[20])) return 0;
            if (!write(f->pc,f->sp+40,8,f->x[19])) return 0;
            break;
        case 0x89602b8:
            if (!write(f->pc,f->sp+48,8,f->x[29])) return 0;
            if (!write(f->pc,f->sp+56,8,f->x[30])) return 0;
            break;
        case 0x89602bc: f->x[29]=f->sp+48; break;
        case 0x89602c0:
            if (!read(f->pc,f->x[0]+0x5a8,8,&v)) return 0;
            f->x[22]=v; break;
        case 0x89602c4:
            if (!f->x[22]) return -2; /* logging path outside this prefix */
            break;
        case 0x89602c8: f->x[19]=f->x[3]; break;
        case 0x89602cc:
            if (!(uint32_t)f->x[3]) return -2;
            break;
        case 0x89602d0: f->x[20]=f->x[2]; break;
        case 0x89602d4: f->x[21]=f->x[1]; break;
        case 0x89602d8:
            if (!read(f->pc,f->x[20],4,&v)) return 0;
            f->x[2]=(uint32_t)v; f->x[20]+=4; break;
        default: return -2;
        }
        ++f->retired;
        f->pc+=4;
    }
}
