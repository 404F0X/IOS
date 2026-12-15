#ifndef RECOVERED_VNODE_GETWITHVID_H
#define RECOVERED_VNODE_GETWITHVID_H
#include "apfs_hash_lookup.h"

/* 819E840 under vnode_list_mtx. Shared by sampling and process_vp. */
int vnode_remove_free_reference(const mapper_bus *, mapper_word vnode,
    mapper_word return_pc, apfs_hash_lookup_result *);

/* 81A6320. X0=vnode, W1=vid. Return the errno in value. */
int vnode_getwithvid_reference(const mapper_bus *bus, mapper_word vnode,
    mapper_word vid, mapper_word return_pc, unsigned profile, apfs_hash_lookup_result *out);
#endif
