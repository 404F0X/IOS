/*
 * Copyright (c) 2000-2020 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 *
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 */

/* Complete public10063.141.1 vnode_pageout algorithm. Models below normalize
 * primitive services; target142.1 machine code independently defines ABI and
 * execution. A stopped primitive longjmps to the API boundary, leaving result
 * untouched. This oracle never handles a guest service or supplies FS success.
 */
#include "pageout_layout.h"
#include <setjmp.h>
#include <sys/types.h>
#include <string.h>
typedef uint64_t U,vm_object_offset_t,vfs_context_t;
typedef uint32_t upl_offset_t,upl_size_t;
typedef int64_t daddr64_t;
typedef int pager_return_t;
typedef struct {uint32_t physical,flags;} upl_page_info_t;
struct public_upl {U guest;upl_page_info_t *pages;};
typedef struct public_upl *upl_t;
struct public_vfsconf {uint32_t vfc_vfsflags;};
struct public_mount {struct public_vfsconf *mnt_vtable;};
struct vnode {U guest;uint32_t v_type,v_tag;void *ubc;struct public_mount *v_mount;U file_size;};
enum {PS_CONTEXT,PS_GETALWAYS,PS_PAGEOUT,PS_PUT,PS_ABORT,PS_COMMIT,
      PS_CREATE_UPL,PS_NFS_INVALIDATE,PS_OFFTOBLK,PS_BUF_INVALIDATE,PS_PANIC};
typedef int (*pageout_service)(unsigned,const U*,U*);
static _Thread_local pageout_service service;
static _Thread_local jmp_buf boundary;
static _Thread_local int boundary_status;
static _Thread_local U descriptor;
static U invoke(unsigned id,U a,U b,U c,U d,U e,U f,U g){
 U args[8]={a,b,c,d,e,f,g,0},result=0;
 int status=service(id,args,&result);
 if(status){boundary_status=status;longjmp(boundary,1);}return result;
}
#define PAGER_SUCCESS 0
#define PAGER_ERROR 2
#define EINVAL 22
#define PAGE_SIZE 0x4000
#define UPL_NOCOMMIT 2
#define UPL_VNODE_PAGER 8
#define UPL_MSYNC 0x10
#define UPL_UBC_MSYNC 0x02000000ULL
#define UPL_RET_ONLY_DIRTY 0x20
#define UPL_UBC_PAGEOUT 0x04000000ULL
#define UPL_ABORT_FREE_ON_EMPTY 8
#define UPL_COMMIT_FREE_ON_EMPTY 1
#define VT_NFS 2
#define VFC_VFSVNOP_PAGEOUTV2 0x4000
#define VM_KERN_MEMORY_FILE 20
#define KERN_SUCCESS 0
#define KERNEL_DEBUG_CONSTANT_IST(...) ((void)0)
#define UBCINFOEXISTS(v) ((v)->v_type==1&&(v)->ubc)
#define upl_page_present(p,i) ((p)[i].physical!=0)
#define upl_dirty_page(p,i) (((p)[i].flags&4)!=0)
static U upl_address(upl_t u){return u?u->guest:0;}
static vfs_context_t vfs_context_current(void){return invoke(PS_CONTEXT,0,0,0,0,0,0,0);}
static int vnode_getalways_from_pager(struct vnode*v){return invoke(PS_GETALWAYS,v->guest,0,0,0,0,0,0);}
static void vnode_put_from_pager(struct vnode*v){invoke(PS_PUT,v->guest,0,0,0,0,0,0);}
static void panic(const char*fmt,int error,struct vnode*v){(void)fmt;invoke(PS_PANIC,v->guest,error,0,0,0,0,0);boundary_status=-100;longjmp(boundary,1);}
static int VNOP_PAGEOUT(struct vnode*v,upl_t u,upl_offset_t off,off_t foff,size_t size,int flags,vfs_context_t ctx){
 struct target_vnop_pageout_args args={descriptor,v->guest,upl_address(u),off,0,(U)foff,size,(uint32_t)flags,0,ctx};
 return invoke(PS_PAGEOUT,(U)(uintptr_t)&args,sizeof(args),0,0,0,0,0);
}
static void ubc_upl_abort_range(upl_t u,upl_offset_t off,upl_size_t size,int flags){invoke(PS_ABORT,upl_address(u),off,size,flags,0,0,0);}
static void ubc_upl_commit_range(upl_t u,upl_offset_t off,upl_size_t size,int flags){invoke(PS_COMMIT,upl_address(u),off,size,flags,0,0,0);}
static int ubc_create_upl_kernel(struct vnode*v,U off,U size,upl_t*out,upl_page_info_t**pl,U flags,int tag){return invoke(PS_CREATE_UPL,v->guest,off,size,(U)(uintptr_t)out,(U)(uintptr_t)pl,flags,tag);}
static upl_page_info_t*ubc_upl_pageinfo(upl_t u){return u->pages;}
static U ubc_getsize(struct vnode*v){return v->file_size;}
static int nfs_buf_page_inval(struct vnode*v,off_t off){return invoke(PS_NFS_INVALIDATE,v->guest,off,0,0,0,0,0);}
static daddr64_t ubc_offtoblk(struct vnode*v,off_t off){return invoke(PS_OFFTOBLK,v->guest,off,0,0,0,0,0);}
static int buf_invalblkno(struct vnode*v,daddr64_t block,int flags){return invoke(PS_BUF_INVALIDATE,v->guest,block,flags,0,0,0,0);}

pager_return_t
vnode_pageout(struct vnode *vp,
    upl_t                   upl,
    upl_offset_t            upl_offset,
    vm_object_offset_t      f_offset,
    upl_size_t              size,
    int                     flags,
    int                     *errorp)
{
	int             result = PAGER_SUCCESS;
	int             error = 0;
	int             error_ret = 0;
	daddr64_t blkno;
	int isize;
	int pg_index;
	int base_index;
	upl_offset_t offset;
	upl_page_info_t *pl;
	vfs_context_t ctx = vfs_context_current();      /* pager context */

	isize = (int)size;

	/*
	 * This call is non-blocking and does not ever fail but it can
	 * only be made when there is other explicit synchronization
	 * with reclaiming of the vnode which, in this path, is provided
	 * by the paging in progress counter.
	 *
	 * In addition, this may also be entered via explicit ubc_msync
	 * calls or vm_swapfile_io where the existing iocount provides
	 * the necessary synchronization. Ideally we would not take an
	 * additional iocount here in the cases where an explcit iocount
	 * has already been taken but this call doesn't cause a deadlock
	 * as other forms of vnode_get* might if this thread has already
	 * taken an iocount.
	 */
	error = vnode_getalways_from_pager(vp);
	if (error != 0) {
		/* This can't happen */
		panic("vnode_getalways returned %d for vp %p", error, vp);
	}

	if (isize <= 0) {
		result    = PAGER_ERROR;
		error_ret = EINVAL;
		goto out;
	}

	if (UBCINFOEXISTS(vp) == 0) {
		result    = PAGER_ERROR;
		error_ret = EINVAL;

		if (upl && !(flags & UPL_NOCOMMIT)) {
			ubc_upl_abort_range(upl, upl_offset, size, UPL_ABORT_FREE_ON_EMPTY);
		}
		goto out;
	}
	if (!(flags & UPL_VNODE_PAGER)) {
		/*
		 * This is a pageout from the default pager,
		 * just go ahead and call vnop_pageout since
		 * it has already sorted out the dirty ranges
		 */
		KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
		    (MACHDBG_CODE(DBG_MACH_VM, 1)) | DBG_FUNC_START,
		    size, 1, 0, 0, 0);

		if ((error_ret = VNOP_PAGEOUT(vp, upl, upl_offset, (off_t)f_offset,
		    (size_t)size, flags, ctx))) {
			result = PAGER_ERROR;
		}

		KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
		    (MACHDBG_CODE(DBG_MACH_VM, 1)) | DBG_FUNC_END,
		    size, 1, 0, 0, 0);

		goto out;
	}
	if (upl == NULL) {
		int                     request_flags;

		if (vp->v_mount->mnt_vtable->vfc_vfsflags & VFC_VFSVNOP_PAGEOUTV2) {
			/*
			 * filesystem has requested the new form of VNOP_PAGEOUT for file
			 * backed objects... we will not grab the UPL befofe calling VNOP_PAGEOUT...
			 * it is the fileystem's responsibility to grab the range we're denoting
			 * via 'f_offset' and 'size' into a UPL... this allows the filesystem to first
			 * take any locks it needs, before effectively locking the pages into a UPL...
			 */
			KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
			    (MACHDBG_CODE(DBG_MACH_VM, 1)) | DBG_FUNC_START,
			    size, (int)f_offset, 0, 0, 0);

			if ((error_ret = VNOP_PAGEOUT(vp, NULL, upl_offset, (off_t)f_offset,
			    size, flags, ctx))) {
				result = PAGER_ERROR;
			}
			KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
			    (MACHDBG_CODE(DBG_MACH_VM, 1)) | DBG_FUNC_END,
			    size, 0, 0, 0, 0);

			goto out;
		}
		if (flags & UPL_MSYNC) {
			request_flags = UPL_UBC_MSYNC | UPL_RET_ONLY_DIRTY;
		} else {
			request_flags = UPL_UBC_PAGEOUT | UPL_RET_ONLY_DIRTY;
		}

		if (ubc_create_upl_kernel(vp, f_offset, size, &upl, &pl, request_flags, VM_KERN_MEMORY_FILE) != KERN_SUCCESS) {
			result    = PAGER_ERROR;
			error_ret = EINVAL;
			goto out;
		}
		upl_offset = 0;
	} else {
		pl = ubc_upl_pageinfo(upl);
	}

	/*
	 * Ignore any non-present pages at the end of the
	 * UPL so that we aren't looking at a upl that
	 * may already have been freed by the preceeding
	 * aborts/completions.
	 */
	base_index = upl_offset / PAGE_SIZE;

	for (pg_index = (upl_offset + isize) / PAGE_SIZE; pg_index > base_index;) {
		if (upl_page_present(pl, --pg_index)) {
			break;
		}
		if (pg_index == base_index) {
			/*
			 * no pages were returned, so release
			 * our hold on the upl and leave
			 */
			if (!(flags & UPL_NOCOMMIT)) {
				ubc_upl_abort_range(upl, upl_offset, isize, UPL_ABORT_FREE_ON_EMPTY);
			}

			goto out;
		}
	}
	isize = ((pg_index + 1) - base_index) * PAGE_SIZE;

	/*
	 * we come here for pageouts to 'real' files and
	 * for msyncs...  the upl may not contain any
	 * dirty pages.. it's our responsibility to sort
	 * through it and find the 'runs' of dirty pages
	 * to call VNOP_PAGEOUT on...
	 */

	if (ubc_getsize(vp) == 0) {
		/*
		 * if the file has been effectively deleted, then
		 * we need to go through the UPL and invalidate any
		 * buffer headers we might have that reference any
		 * of it's pages
		 */
		for (offset = upl_offset; isize; isize -= PAGE_SIZE, offset += PAGE_SIZE) {
			if (vp->v_tag == VT_NFS) {
				/* check with nfs if page is OK to drop */
				error = nfs_buf_page_inval(vp, (off_t)f_offset);
			} else {
				blkno = ubc_offtoblk(vp, (off_t)f_offset);
				error = buf_invalblkno(vp, blkno, 0);
			}
			if (error) {
				if (!(flags & UPL_NOCOMMIT)) {
					ubc_upl_abort_range(upl, offset, PAGE_SIZE, UPL_ABORT_FREE_ON_EMPTY);
				}
				if (error_ret == 0) {
					error_ret = error;
				}
				result = PAGER_ERROR;
			} else if (!(flags & UPL_NOCOMMIT)) {
				ubc_upl_commit_range(upl, offset, PAGE_SIZE, UPL_COMMIT_FREE_ON_EMPTY);
			}
			f_offset += PAGE_SIZE;
		}
		goto out;
	}

	offset = upl_offset;
	pg_index = base_index;

	while (isize) {
		int  xsize;
		int  num_of_pages;

		if (!upl_page_present(pl, pg_index)) {
			/*
			 * we asked for RET_ONLY_DIRTY, so it's possible
			 * to get back empty slots in the UPL
			 * just skip over them
			 */
			f_offset += PAGE_SIZE;
			offset   += PAGE_SIZE;
			isize    -= PAGE_SIZE;
			pg_index++;

			continue;
		}
		if (!upl_dirty_page(pl, pg_index)) {
			/*
			 * if the page is not dirty and reached here it is
			 * marked precious or it is due to invalidation in
			 * memory_object_lock request as part of truncation
			 * We also get here from vm_object_terminate()
			 * So all you need to do in these
			 * cases is to invalidate incore buffer if it is there
			 * Note we must not sleep here if the buffer is busy - that is
			 * a lock inversion which causes deadlock.
			 */
			if (vp->v_tag == VT_NFS) {
				/* check with nfs if page is OK to drop */
				error = nfs_buf_page_inval(vp, (off_t)f_offset);
			} else {
				blkno = ubc_offtoblk(vp, (off_t)f_offset);
				error = buf_invalblkno(vp, blkno, 0);
			}
			if (error) {
				if (!(flags & UPL_NOCOMMIT)) {
					ubc_upl_abort_range(upl, offset, PAGE_SIZE, UPL_ABORT_FREE_ON_EMPTY);
				}
				if (error_ret == 0) {
					error_ret = error;
				}
				result = PAGER_ERROR;
			} else if (!(flags & UPL_NOCOMMIT)) {
				ubc_upl_commit_range(upl, offset, PAGE_SIZE, UPL_COMMIT_FREE_ON_EMPTY);
			}
			f_offset += PAGE_SIZE;
			offset   += PAGE_SIZE;
			isize    -= PAGE_SIZE;
			pg_index++;

			continue;
		}
		num_of_pages = 1;
		xsize = isize - PAGE_SIZE;

		while (xsize) {
			if (!upl_dirty_page(pl, pg_index + num_of_pages)) {
				break;
			}
			num_of_pages++;
			xsize -= PAGE_SIZE;
		}
		xsize = num_of_pages * PAGE_SIZE;

		KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
		    (MACHDBG_CODE(DBG_MACH_VM, 1)) | DBG_FUNC_START,
		    xsize, (int)f_offset, 0, 0, 0);

		if ((error = VNOP_PAGEOUT(vp, upl, offset, (off_t)f_offset,
		    xsize, flags, ctx))) {
			if (error_ret == 0) {
				error_ret = error;
			}
			result = PAGER_ERROR;
		}
		KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
		    (MACHDBG_CODE(DBG_MACH_VM, 1)) | DBG_FUNC_END,
		    xsize, 0, 0, 0, 0);

		f_offset += xsize;
		offset   += xsize;
		isize    -= xsize;
		pg_index += num_of_pages;
	}
out:
	vnode_put_from_pager(vp);

	if (errorp) {
		*errorp = error_ret;
	}

	return result;
}


/* All stateful primitives are supplied by the independent model caller.
 * Nonzero return is a service boundary, never interpreted as pager success.
 */
int vnode_pageout_public_readable(struct vnode*v,upl_t u,uint32_t off,U foff,
 uint32_t size,int flags,int*errorp,U desc,pageout_service svc,U*result){
 service=svc;descriptor=desc;boundary_status=0;
 if(setjmp(boundary))return boundary_status;
 *result=vnode_pageout(v,u,off,foff,size,flags,errorp);return 0;
}
