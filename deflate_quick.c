/*
 * The deflate_quick deflate strategy, designed to be used when cycles are
 * at a premium.
 *
 * Copyright (C) 2013 Intel Corporation. All rights reserved.
 * Authors:
 *  Wajdi Feghali   <wajdi.k.feghali@intel.com>
 *  Jim Guilford    <james.guilford@intel.com>
 *  Vinodh Gopal    <vinodh.gopal@intel.com>
 *     Erdinc Ozturk   <erdinc.ozturk@intel.com>
 *  Jim Kukunas     <james.t.kukunas@linux.intel.com>
 *
 * Portions are Copyright (C) 2016 12Sided Technology, LLC.
 * Author:
 *  Phil Vachon     <pvachon@12sidedtech.com>
 *
 * For conditions of distribution and use, see copyright notice in zlib.h
 */

#include "zbuild.h"
#include "zmemory.h"
#include "deflate.h"
#include "deflate_p.h"
#include "functable.h"
#include "trees_emit.h"
#include "insert_string_p.h"

extern const ct_data static_ltree[L_CODES+2];
extern const ct_data static_dtree[D_CODES];

/* Returns non-zero when the output buffer is full after closing the block. */
Z_FORCEINLINE static int quick_end_block(deflate_state *s, uint32_t strstart, int last,
                                         const int static_emit) {
    if (!static_emit) {
        /* Tallied symbols are coded by the flush, with trees built for the block */
        if (last || s->sym_next) {
            FLUSH_BLOCK_ONLY(s, s->window, last);
            return (s->strm->avail_out == 0);
        }
        return 0;
    }
    if (s->block_open) {
        zng_tr_emit_end_block(s, static_ltree, last);
        s->block_open = 0;
        s->block_start = (int)strstart;
        PREFIX(flush_pending)(s->strm);
        return (s->strm->avail_out == 0);
    }
    return 0;
}

/* Returns non-zero when the output buffer is full before the block could start. */
Z_FORCEINLINE static int quick_start_block(deflate_state *s, uint32_t strstart, uint32_t lookahead, int last,
                                           const int static_emit) {
    /* Tallied blocks get their header from the flush */
    if (!static_emit)
        return 0;
    if (UNLIKELY(last && s->block_open == 1)) {
        /* Emit end of previous block so the last block can carry the final bit */
        if (quick_end_block(s, strstart, 0, static_emit))
            return 1;
    }
    /* Start new block only when we have lookahead data or it is the last block,
       so that if no input data is given an empty block will not be written */
    if (UNLIKELY(s->block_open == 0 && (last || lookahead > 0))) {
        zng_tr_emit_tree(s, STATIC_TREES, last);
        s->block_open = 1 + last;
        s->block_start = (int)strstart;
    }
    return 0;
}

/* Direct emission writes into the pending buffer, so room is made before each
   symbol. Returns non-zero when the output buffer is full. */
Z_FORCEINLINE static int quick_flush_pending(deflate_state *s, const int static_emit) {
    /* Tallied symbols reach the pending buffer only at the block flush */
    if (!static_emit)
        return 0;
    if (UNLIKELY(s->pending + ((BIT_BUF_SIZE + 7) >> 3) >= s->pending_buf_size)) {
        PREFIX(flush_pending)(s->strm);
        return (s->strm->avail_out == 0);
    }
    return 0;
}

/* Returns non-zero when the output buffer is full after a block flush. */
Z_FORCEINLINE static int quick_emit_lit(deflate_state *s, unsigned char * const sym_buf,
                                        const unsigned int sym_end, unsigned int *sym_next,
                                        uint8_t lit, uint32_t *strstart, uint32_t *lookahead,
                                        const int static_emit) {
    if (static_emit) {
        zng_tr_emit_lit(s, static_ltree, lit);
        (*strstart)++;
        (*lookahead)--;
        return 0;
    }
    unsigned int sx = *sym_next;
#if OPTIMAL_CMP >= 32
    zng_memwrite_4(&sym_buf[sx], Z_U32_TO_LE((uint32_t)lit << 16));
#else
    sym_buf[sx] = 0;
    sym_buf[sx + 1] = 0;
    sym_buf[sx + 2] = lit;
#endif
    sx += 3;
    *sym_next = sx;
    s->dyn_ltree[lit].Freq++;
    Tracevv((stderr, "%c", lit));
    (*strstart)++;
    (*lookahead)--;
    if (UNLIKELY(sx == sym_end)) {
        s->sym_next = sx;
        s->strstart = *strstart;
        s->lookahead = *lookahead;
        int full = quick_end_block(s, *strstart, 0, static_emit);
        *sym_next = s->sym_next;
        return full;
    }
    return 0;
}

/* Returns non-zero when the output buffer is full after a block flush. */
Z_FORCEINLINE static int quick_emit_dist(deflate_state *s, unsigned char * const sym_buf,
                                         const unsigned int sym_end, unsigned int *sym_next,
                                         uint32_t match_len, uint32_t dist, uint32_t *strstart,
                                         uint32_t *lookahead, const int static_emit) {
    uint32_t len = match_len - STD_MIN_MATCH;
    if (static_emit) {
        zng_tr_emit_dist(s, static_ltree, static_dtree, len, dist);
        *lookahead -= match_len;
        *strstart += match_len;
        return 0;
    }
    unsigned int sx = *sym_next;
#if OPTIMAL_CMP >= 32
    zng_memwrite_4(&sym_buf[sx], Z_U32_TO_LE(dist | (len << 16)));
#else
    sym_buf[sx] = (uint8_t)dist;
    sym_buf[sx + 1] = (uint8_t)(dist >> 8);
    sym_buf[sx + 2] = (uint8_t)len;
#endif
    sx += 3;
    *sym_next = sx;
    uint32_t d = dist - 1;
    Assert(d < MAX_DIST(s) && (uint16_t)d_code(d) < (uint16_t)D_CODES, "zng_tr_tally: bad match");
    s->dyn_ltree[zng_length_code[len] + LITERALS + 1].Freq++;
    s->dyn_dtree[d_code(d)].Freq++;
    *lookahead -= match_len;
    *strstart += match_len;
    if (UNLIKELY(sx == sym_end)) {
        s->sym_next = sx;
        s->strstart = *strstart;
        s->lookahead = *lookahead;
        int full = quick_end_block(s, *strstart, 0, static_emit);
        *sym_next = s->sym_next;
        return full;
    }
    return 0;
}

/* static_emit is a compile-time constant, so each instantiation keeps only its own mode. */
Z_FORCEINLINE static block_state deflate_quick_impl(deflate_state *s, int flush, const int static_emit) {
    unsigned char * const window = s->window;
    Pos * const head = s->head;
    const uint32_t max_dist = MAX_DIST(s);
    unsigned char * const sym_buf = static_emit ? NULL : s->sym_buf;
    const unsigned int sym_end = static_emit ? 0 : s->sym_end;
    unsigned int sym_next = static_emit ? 0 : s->sym_next;
    /* Carrying the scan state in locals keeps it in callee-saved registers
       across the compare256 and flush calls, instead of a load and store
       pair through the state on every symbol. */
    uint32_t strstart = s->strstart;
    uint32_t lookahead = s->lookahead;
    unsigned last = (flush == Z_FINISH) ? 1 : 0;

    if (quick_start_block(s, strstart, lookahead, last, static_emit))
        return need_more;

    for (;;) {
        if (quick_flush_pending(s, static_emit)) {
            s->lookahead = lookahead;
            s->strstart = strstart;
            return (last && s->strm->avail_in == 0 && s->bi_valid == 0 && s->block_open == 0) ? finish_started : need_more;
        }

        if (UNLIKELY(lookahead < MIN_LOOKAHEAD)) {
            if (!static_emit)
                s->sym_next = sym_next;
            s->lookahead = lookahead;
            s->strstart = strstart;
            PREFIX(fill_window)(s);
            lookahead = s->lookahead;
            strstart = s->strstart;
            if (UNLIKELY(lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH))
                return need_more;
            if (UNLIKELY(lookahead == 0))
                break;

            if (UNLIKELY(s->block_open == 0)) {
                /* Start new block when we have lookahead data, so that if no
                   input data is given an empty block will not be written */
                quick_start_block(s, strstart, lookahead, last, static_emit);
            }
        }

        uint32_t str_val = Z_U32_FROM_LE(zng_memread_4(window + strstart));

        if (LIKELY(lookahead >= WANT_MIN_MATCH)) {
            uint32_t h;
            UPDATE_HASH_KNUTH(h, str_val);
            uint32_t hash_head = head[h];
            head[h] = (Pos)strstart;
            uint32_t dist = strstart - hash_head;

            if (dist - 1 < max_dist) {
                const uint8_t *match_start = window + hash_head;
                uint32_t match_val = Z_U32_FROM_LE(zng_memread_4(match_start));

                if (str_val == match_val) {
                    const uint8_t *scan_start = window + strstart;
                    uint64_t diff = zng_memread_8(scan_start + 4) ^ zng_memread_8(match_start + 4);
                    uint32_t match_len;
                    if (LIKELY(diff != 0)) {
                        match_len = 4 + zng_first_diff_byte64(diff);
                    } else {
                        match_len = FUNCTABLE_CALL(compare256)(scan_start + 2, match_start + 2) + 2;
                    }

#if WANT_MIN_MATCH > 4
                    if (match_len >= WANT_MIN_MATCH)
#endif
                    {
                        if (UNLIKELY(match_len > lookahead))
                            match_len = lookahead;

                        Assert(match_len <= STD_MAX_MATCH, "match too long");
                        Assert(strstart <= UINT16_MAX, "strstart should fit in uint16_t");
                        check_match(s, strstart, hash_head, match_len);

                        if (quick_emit_dist(s, sym_buf, sym_end, &sym_next, match_len, dist,
                                            &strstart, &lookahead, static_emit))
                            return need_more;

                        /* A max-length match might continue: keep emitting continuations at the
                         * same distance without a hash lookup as long as possible. */
                        if (UNLIKELY(match_len == STD_MAX_MATCH && lookahead >= MIN_LOOKAHEAD)) {
                            const uint32_t cont_dist = dist;
                            for (;;) {
                                /* Direct emission needs room, let the main loop flush pending */
                                if (static_emit && UNLIKELY(s->pending + ((BIT_BUF_SIZE + 7) >> 3) >= s->pending_buf_size))
                                    break;

                                // Check for continuing match
                                uint32_t cont_len = max_match_continues(window, strstart, cont_dist);
                                if (UNLIKELY(cont_len < 8))
                                    break;

                                check_match(s, strstart, strstart - cont_dist, cont_len);

                                // Emit match
                                if (quick_emit_dist(s, sym_buf, sym_end, &sym_next, cont_len, cont_dist,
                                                    &strstart, &lookahead, static_emit))
                                    return need_more;

                                if (UNLIKELY(lookahead < MIN_LOOKAHEAD))
                                    break; /* not enough lookahead, return to the main loop */
                            }
                        }

                        continue;
                    }
                }
            }
        }

        if (quick_emit_lit(s, sym_buf, sym_end, &sym_next, (uint8_t)str_val,
                           &strstart, &lookahead, static_emit))
            return need_more;
    }

    if (!static_emit)
        s->sym_next = sym_next;
    s->lookahead = lookahead;
    s->strstart = strstart;
    s->insert = strstart < (STD_MIN_MATCH - 1) ? strstart : (STD_MIN_MATCH - 1);
    if (UNLIKELY(last)) {
        if (quick_end_block(s, strstart, 1, static_emit))
            return finish_started;
        return finish_done;
    }

    if (quick_end_block(s, strstart, 0, static_emit))
        return need_more;
    return block_done;
}

Z_INTERNAL block_state deflate_quick(deflate_state *s, int flush) {
    /* Z_FIXED path: every symbol goes straight through the static tables. */
    if (UNLIKELY(s->strategy == Z_FIXED))
        return deflate_quick_impl(s, flush, 1);
    /* Default path: symbols are tallied so the flush builds per-block trees. */
    return deflate_quick_impl(s, flush, 0);
}
