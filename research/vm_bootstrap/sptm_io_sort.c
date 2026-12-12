/*-
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#if defined(LIBC_SCCS) && !defined(lint)
static char sccsid[] = "@(#)qsort.c	8.1 (Berkeley) 6/4/93";
#endif /* LIBC_SCCS and not lint */
/* Derived from apple-oss-distributions/Libc, Libc-1534.100.14,
 * commit a61a5933206342413af76579500f313a045c1c33,
 * stdlib/FreeBSD/qsort.c. The original unmodified source is preserved by
 * sptm_io_sort_check.py in the experiment's upstream-qsort.c.
 *
 * SPTM variant: no recursion-depth/heapsort fallback, es==0 early return,
 * and unsigned 32-bit partition byte lengths before recursive division.
 * Other algorithm choices and comparison order remain the upstream code.
 * Host adaptations: private wrapper name, explicit pointer alignment cast,
 * unused thunk annotation, explicit upstream MIN unsigned conversion, and
 * the actual fixed 24-byte IO comparator/API.
 * This is an algorithm semantic component, not a generic qsort machine model.
 */
#include "sptm_io_sort.h"
#ifndef __unused
#define __unused __attribute__((unused))
#endif

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#ifdef I_AM_QSORT_R
typedef int		 cmp_t(void *, const void *, const void *);
#else
typedef int		 cmp_t(const void *, const void *);
#endif
static inline char	*med3(char *, char *, char *, cmp_t *, void *);
static inline void	 swapfunc(char *, char *, size_t, int, int);

#define	MIN(a, b)	((a) < (b) ? a : b)

/*
 * Qsort routine from Bentley & McIlroy's "Engineering a Sort Function".
 */
#define	swapcode(TYPE, parmi, parmj, n) {		\
	size_t i = (n) / sizeof (TYPE);			\
	TYPE *pi = (TYPE *) (parmi);		\
	TYPE *pj = (TYPE *) (parmj);		\
	do { 						\
		TYPE	t = *pi;		\
		*pi++ = *pj;				\
		*pj++ = t;				\
	} while (--i > 0);				\
}

#define	SWAPINIT(TYPE, a, es) swaptype_ ## TYPE =	\
	((uintptr_t)(a)) % sizeof(TYPE) ||	\
	es % sizeof(TYPE) ? 2 : es == sizeof(TYPE) ? 0 : 1;

static inline void
swapfunc(char *a, char *b, size_t n, int swaptype_long, int swaptype_int)
{
	if (swaptype_long <= 1)
		swapcode(long, a, b, n)
	else if (swaptype_int <= 1)
		swapcode(int, a, b, n)
	else
		swapcode(char, a, b, n)
}

#define	swap(a, b)					\
	if (swaptype_long == 0) {			\
		long t = *(long *)(a);			\
		*(long *)(a) = *(long *)(b);		\
		*(long *)(b) = t;			\
	} else if (swaptype_int == 0) {			\
		int t = *(int *)(a);			\
		*(int *)(a) = *(int *)(b);		\
		*(int *)(b) = t;			\
	} else						\
		swapfunc(a, b, es, swaptype_long, swaptype_int)

#define	vecswap(a, b, n)				\
	if ((n) > 0) swapfunc(a, b, n, swaptype_long, swaptype_int)

#ifdef I_AM_QSORT_R
#define	CMP(t, x, y) (cmp((t), (x), (y)))
#else
#define	CMP(t, x, y) (cmp((x), (y)))
#endif

/*
 * Find the median of 3 elements
 */
static inline char *
med3(char *a, char *b, char *c, cmp_t *cmp, void *thunk
#ifndef I_AM_QSORT_R
__unused
#endif
)
{
	return CMP(thunk, a, b) < 0 ?
	       (CMP(thunk, b, c) < 0 ? b : (CMP(thunk, a, c) < 0 ? c : a ))
	      :(CMP(thunk, b, c) > 0 ? b : (CMP(thunk, a, c) < 0 ? a : c ));
}

/*
 * Simple insertion sort routine.
 */
static bool
_isort(void *a, size_t n, size_t es, void *thunk __unused, cmp_t *cmp, int swap_limit, int swaptype_long, int swaptype_int)
{
	int swap_cnt = 0;
	for (char *pm = (char *)a + es; pm < (char *)a + n * es; pm += es) {
		for (char *pl = pm; pl > (char *)a && CMP(thunk, pl - es, pl) > 0;
				pl -= es) {
			swap(pl, pl - es);
			if (swap_limit && ++swap_cnt > swap_limit) return false;
		}
	}
	return true;
}

#ifdef I_AM_QSORT_R
static void
_qsort(void *a, size_t n, size_t es, void *thunk, cmp_t *cmp)
#else
#define	thunk NULL
static void
_qsort(void *a, size_t n, size_t es, cmp_t *cmp)
#endif
{
	char *pa, *pb, *pc, *pd, *pl, *pm, *pn;
	size_t d1, d2;
	int cmp_result;
	int swaptype_long, swaptype_int, swap_cnt;

loop:
	if (es == 0)
		return;
	SWAPINIT(long, a, es);
	SWAPINIT(int, a, es);
	swap_cnt = 0;


	if (n <= 7) {
		/*
		 * For sufficiently small inputs, we'll just insertion sort.
		 *
		 * Pass 0 as swap limit, since this must complete.
		 */
		_isort(a, n, es, thunk, cmp, 0, swaptype_long, swaptype_int);
		return;
	}

	/*
	 * Compute the pseudomedian.  Small arrays use 3 samples, large ones use 9.
	 */
	pl = a;
	pm = (char *)a + (n / 2) * es;
	pn = (char *)a + (n - 1) * es;
	if (n > 40) {
		size_t d = (n / 8) * es;

		pl = med3(pl, pl + d, pl + 2 * d, cmp, thunk);
		pm = med3(pm - d, pm, pm + d, cmp, thunk);
		pn = med3(pn - 2 * d, pn - d, pn, cmp, thunk);
	}
	pm = med3(pl, pm, pn, cmp, thunk);

	/*
	 * Pull the median to the front, starting us with:
	 *
	 * +-+-------------+
	 * |=|      ?      |
	 * +-+-------------+
	 * a pa,pb         pc,pd
	 */
	swap(a, pm);
	pa = pb = (char *)a + es;
	pc = pd = (char *)a + (n - 1) * es;

	for (;;) {
		/*
		 * - Move b forward while it's less than the median
		 * - Move c backwards while it's greater than the median
		 * - When equal to the median, swap to the outside
		 */
		while (pb <= pc && (cmp_result = CMP(thunk, pb, a)) <= 0) {
			if (cmp_result == 0) {
				swap_cnt = 1;
				swap(pa, pb);
				pa += es;
			}
			pb += es;
		}
		while (pb <= pc && (cmp_result = CMP(thunk, pc, a)) >= 0) {
			if (cmp_result == 0) {
				swap_cnt = 1;
				swap(pc, pd);
				pd -= es;
			}
			pc -= es;
		}
		if (pb > pc)
			break;
		swap(pb, pc);
		swap_cnt = 1;
		pb += es;
		pc -= es;
	}

	/*
	 * Now we've got:
	 *
	 * +---+-----+-----+---+
	 * | = |  <  |  >  | = |
	 * +---+-----+-----+---+
	 * a   pa  pc,pb   pd  pn
	 *
	 * So swap the '=' into the middle
	 */

	pn = (char *)a + n * es;
	d1 = MIN(pa - (char *)a, pb - pa);
	vecswap(a, pb - d1, d1);
	d1 = MIN((size_t)(pd - pc), pn - pd - es);
	vecswap(pb, pn - d1, d1);

	/*
	 * +-----+---+---+-----+
	 * |  <  |   =   |  >  |
	 * +-----+---+---+-----+
	 * a                   pn
	 */

	if (swap_cnt == 0) {  /* Switch to insertion sort */
		int r = 1 + n / 4; /* n > 7, so r >= 2 */
		if (!_isort(a, n, es, thunk, cmp, r, swaptype_long, swaptype_int)) {
			goto nevermind;
		}
		return;
	}
nevermind:

	/* SPTM 6D698/6D69C: truncate only these partition byte lengths. */
	d1 = (uint32_t)(pb - pa);
	d2 = (uint32_t)(pd - pc);
	if (d1 <= d2) {
		/* Recurse on left partition, then iterate on right partition */
		if (d1 > es) {
#ifdef I_AM_QSORT_R
			_qsort(a, d1 / es, es, thunk, cmp);
#else
			_qsort(a, d1 / es, es, cmp);
#endif
		}
		if (d2 > es) {
			/* Iterate rather than recurse to save stack space */
			/* qsort(pn - d2, d2 / es, es, cmp); */
			a = pn - d2;
			n = d2 / es;
			goto loop;
		}
	} else {
		/* Recurse on right partition, then iterate on left partition */
		if (d2 > es) {
#ifdef I_AM_QSORT_R
			_qsort(pn - d2, d2 / es, es, thunk, cmp);
#else
			_qsort(pn - d2, d2 / es, es, cmp);
#endif
		}
		if (d1 > es) {
			/* Iterate rather than recurse to save stack space */
			/* qsort(a, d1 / es, es, cmp); */
			n = d1 / es;
			goto loop;
		}
	}
}

static void
#ifdef I_AM_QSORT_R
community_qsort_r(void *a, size_t n, size_t es, void *thunk, cmp_t *cmp)
#else
community_qsort(void *a, size_t n, size_t es, cmp_t *cmp)
#endif
{
	_qsort(a, n, es,
#ifdef I_AM_QSORT_R
		thunk,
#endif
		cmp);
}

/* The caller at SPTM 8A218 passes the comparator at 86660. Word 2 travels
 * with each row but does not participate in the interval comparison.
 * Arithmetic deliberately wraps modulo 2^64, as ADD Xn does on the target.
 */
static _Thread_local uint64_t io_comparisons;

static uint64_t
io_load64(const unsigned char *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i)
        v |= (uint64_t)p[i] << (i * 8);
    return v;
}

static int
io_compare(const void *av, const void *bv)
{
    const unsigned char *ap = av, *bp = bv;
    uint64_t bstart = io_load64(bp), blen = io_load64(bp + 8);
    uint64_t astart = io_load64(ap);
    ++io_comparisons;
    if (bstart + blen <= astart)
        return 1;
    return astart + io_load64(ap + 8) <= bstart ? -1 : 0;
}

int
vm_sptm_io_sort_rows(void *rows, size_t row_bytes, size_t count,
                    uint64_t *comparisons)
{
    /* row_bytes is the available byte capacity, not the element stride.
     * The semantic API is fixed to the actual caller's 24-byte row layout.
     */
    if (comparisons)
        *comparisons = 0;
    if (count > SIZE_MAX / 24 || count * 24 > row_bytes || (count && !rows))
        return 1;
    if (!count)
        return 0;
    io_comparisons = 0;
    community_qsort(rows, count, 24, io_compare);
    if (comparisons)
        *comparisons = io_comparisons;
    return 0;
}

/* The separate region caller at 88618 selects comparator 88750. Keep its
 * counter and comparison relation independent from the existing IO API. */
static _Thread_local uint64_t region_comparisons;

static uint32_t
region_pages(const unsigned char *p)
{
    return (uint32_t)p[16] | (uint32_t)p[17] << 8 |
           (uint32_t)p[18] << 16 | (uint32_t)p[19] << 24;
}

static int
region_compare(const void *av, const void *bv)
{
    uint32_t bp = region_pages(bv), ap = region_pages(av);
    ++region_comparisons;
    return ap < bp ? 1 : ap > bp ? -1 : 0;
}

int
vm_sptm_region_sort_rows(void *rows, size_t row_bytes, size_t count,
                        uint64_t *comparisons)
{
    if (comparisons)
        *comparisons = 0;
    if (count > SIZE_MAX / 24 || count * 24 > row_bytes || (count && !rows))
        return 1;
    if (!count)
        return 0;
    region_comparisons = 0;
    community_qsort(rows, count, 24, region_compare);
    if (comparisons)
        *comparisons = region_comparisons;
    return 0;
}
