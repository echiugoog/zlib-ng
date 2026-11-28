/* compress_block_avx2.c -- AVX2/BMI2 version of compress_block
 * For conditions of distribution and use, see copyright notice in zlib.h
 */

#include "zbuild.h"

#ifdef X86_AVX2

#include "zendian.h"
#include "zmemory.h"
#include "deflate.h"
#include "deflate_p.h"
#include "trees.h"
#include "trees_emit.h"

Z_INTERNAL void compress_block_avx2(deflate_state *s, const ct_data *ltree, const ct_data *dtree) {
    compress_block_impl(s, ltree, dtree);
}

#endif
