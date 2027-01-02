/* Reconstructed from TXM fa924a54-3f38-3e38-9ffc-b8eb6fcc9f34, 260ac..26194. */
#include "context.h"
#define TXM_BASE UINT64_C(0xfffffff017000000)
#define PC(offset) (TXM_BASE + (offset))
_Static_assert(sizeof(txm_der_context) == 24, "three-qword parser context");

static txm_context_result stopped(uint64_t pc)
{
    return (txm_context_result){0, 0, pc};
}

static txm_context_result completed(uint32_t status)
{
    return (txm_context_result){1, status, 0};
}

txm_context_result txm_context_initialize(const txm_context_services *s,
    uint64_t owner, uint64_t output, uint64_t der, uint64_t length)
{
    txm_der_context parsed = {0}, copied;
    uint64_t returned, sentinel;

    /* STP Q0,Q0 at 260d8/260dc: retain the earlier beat on a later fault. */
    for (unsigned offset = 0; offset < 64; offset += 16) {
        uint64_t pc = offset < 32 ? PC(0x260d8) : PC(0x260dc);
        if (!s->zero16(s->opaque, pc, output + offset))
            return stopped(pc);
    }
    if (!der)
        return completed(0x12c40);
    if (!length)
        return completed(0x22c40);
    if (length > UINT64_MAX - der)
        return completed(0x32140);
    if (!owner)
        return completed(0x40240);

    if (!s->parse(s->opaque, owner, der, der + length, &parsed, &returned))
        return stopped(PC(0x26124));
    if (!s->read64(s->opaque, PC(0x26130), PC(0x5c228), &sentinel))
        return stopped(PC(0x26130));
    if (returned != sentinel)
        return completed(0x50140);

    /* The target copies all 24 bytes before the second call. */
    copied = parsed;
    if (!s->materialize(s->opaque, owner, &copied, output, &returned))
        return stopped(PC(0x26158));
    if (!s->read64(s->opaque, PC(0x2615c), PC(0x5c228), &sentinel))
        return stopped(PC(0x2615c));
    return completed(returned == sentinel ? 0x40 : 0x60140);
}
