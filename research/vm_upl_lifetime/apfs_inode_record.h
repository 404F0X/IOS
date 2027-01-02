#ifndef APFS_INODE_RECORD_H
#define APFS_INODE_RECORD_H
#include "apfs_hash_lookup.h"

/* Ordinary type-3 inode, without xfields, software profile 7.
 * A7A0C78: X0=key, X1=key bytes, X2=value, X3=value bytes,
 * X4=context {volume, decoded inode, object ID, uint32_t error, flag}.
 * A79F53C: X0=volume, X1=key, X2=key bytes, X3=value, X4=value bytes.
 * Both function entries take the caller SP. A79F87C resumes the real
 * zalloc return using actual X0, live X20/X21/X23/X26 and decoder SP.
 * A7A0CC4 resumes the callback using X0, X19=context and callback SP.
 * Allocation is an explicit pending call, never a fabricated pointer.
 * When the decoder's real LR is A7A0CC4, the callback is finished too.
 * All frame spills, restores and record stores use the supplied Bus.
 * PAC is represented by the ABI; other record kinds/xfields stop strictly.
 */
int apfs_inode_record_reference(const mapper_bus *, mapper_word entry,
    const mapper_word x[31], mapper_word sp, unsigned profile,
    apfs_hash_lookup_result *);
#endif
