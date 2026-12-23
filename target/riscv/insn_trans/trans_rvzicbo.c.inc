/*
 * RISC-V translation routines for the RISC-V CBO Extension.
 *
 * Copyright (c) 2021 Philipp Tomsich, philipp.tomsich@vrull.eu
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 or later, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#define REQUIRE_ZICBOM(ctx) do {     \
    if (!ctx->cfg_ptr->ext_zicbom) { \
        return false;                \
    }                                \
} while (0)

#define REQUIRE_ZICBOZ(ctx) do {     \
    if (!ctx->cfg_ptr->ext_zicboz) { \
        return false;                \
    }                                \
} while (0)

/*
 * The one access of a cache-block operation or a prefetch, addressed by rs1,
 * the one source: a block-sized store for cbo.zero, performed by its helper,
 * and an address-only position for the others.
 * PLAN 02 §1.2: "A block zero (DC ZVA, CBO.ZERO) is one block-sized store."
 * PLAN 04 §2.1: "address-only operations with `width = 0`"
 */
static void facts_cbo(int rs1, unsigned int block)
{
    InsnFactsMask addr = {};

    facts_src(&addr, REG_ROLE_GPR, rs1);
    insn_facts_helper_access(tcg_ctx->insn_facts,
                             block ? ACCESS_STORE : ACCESS_LOAD, block, &addr,
                             NULL, 0);
}

#define REQUIRE_ZICBOP(ctx) do {     \
    if (!ctx->cfg_ptr->ext_zicbop) { \
        return false;                \
    }                                \
} while (0)

/*
 * A Zicbop prefetch: a hint the emulator does nothing for, with one
 * address-only position at rs1, the one source, plus the offset the encoding
 * carries.
 * PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB
 * maintenance operation by address carry a synthesized effective address"
 */
static bool gen_prefetch(DisasContext *ctx, arg_i *a)
{
    REQUIRE_ZICBOP(ctx);
    facts_reg(REG_ROLE_GPR, a->rs1, false);
    facts_imm(a->imm, -1, true);
    facts_cbo(a->rs1, 0);
    facts_address_only(ctx, a->rs1, a->imm);
    return true;
}

static bool trans_prefetch_i(DisasContext *ctx, arg_prefetch_i *a)
{
    return gen_prefetch(ctx, a);
}

static bool trans_prefetch_r(DisasContext *ctx, arg_prefetch_r *a)
{
    return gen_prefetch(ctx, a);
}

static bool trans_prefetch_w(DisasContext *ctx, arg_prefetch_w *a)
{
    return gen_prefetch(ctx, a);
}

static bool trans_cbo_clean(DisasContext *ctx, arg_cbo_clean *a)
{
    REQUIRE_ZICBOM(ctx);
    TCGv src = get_address(ctx, a->rs1, 0);

    facts_cbo(a->rs1, 0);
    gen_helper_cbo_clean_flush(tcg_env, src);
    /*
     * PLAN 04 §2.2: "Address-only operations fire one callback with
     * `size = 0` at the synthesized address"
     */
    facts_address_only(ctx, a->rs1, 0);
    return true;
}

static bool trans_cbo_flush(DisasContext *ctx, arg_cbo_flush *a)
{
    REQUIRE_ZICBOM(ctx);
    TCGv src = get_address(ctx, a->rs1, 0);

    facts_cbo(a->rs1, 0);
    gen_helper_cbo_clean_flush(tcg_env, src);
    /*
     * PLAN 04 §2.2: "Address-only operations fire one callback with
     * `size = 0` at the synthesized address"
     */
    facts_address_only(ctx, a->rs1, 0);
    return true;
}

static bool trans_cbo_inval(DisasContext *ctx, arg_cbo_inval *a)
{
    REQUIRE_ZICBOM(ctx);
    TCGv src = get_address(ctx, a->rs1, 0);

    facts_cbo(a->rs1, 0);
    gen_helper_cbo_inval(tcg_env, src);
    /*
     * PLAN 04 §2.2: "Address-only operations fire one callback with
     * `size = 0` at the synthesized address"
     */
    facts_address_only(ctx, a->rs1, 0);
    return true;
}

static bool trans_cbo_zero(DisasContext *ctx, arg_cbo_zero *a)
{
    REQUIRE_ZICBOZ(ctx);
    TCGv src = get_address(ctx, a->rs1, 0);

    /*
     * PLAN 02 §1.2: "A block zero (DC ZVA, CBO.ZERO) is one block-sized
     * store."
     */
    facts_cbo(a->rs1, ctx->cfg_ptr->cboz_blocksize);
    gen_helper_cbo_zero(tcg_env, src);
    facts_block_store(ctx, src, ctx->cfg_ptr->cboz_blocksize);
    return true;
}
