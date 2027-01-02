/*
 * RISC-V translation routines for the Svinval Standard Instruction Set.
 *
 * Copyright (c) 2020-2022 PLCT lab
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

#define REQUIRE_SVINVAL(ctx) do {          \
    if (!ctx->cfg_ptr->ext_svinval) {      \
        return false;                      \
    }                                      \
} while (0)

static bool trans_sinval_vma(DisasContext *ctx, arg_sinval_vma *a)
{
    REQUIRE_SVINVAL(ctx);
    /* Do the same as sfence.vma currently */
    REQUIRE_EXT(ctx, RVS);
#ifndef CONFIG_USER_ONLY
    /*
     * PLAN 02 §1.2: "A software prefetch, a cache operation by address and a
     * TLB maintenance operation by address carry a synthesized effective
     * address"
     */
    facts_tlb(a->rs1, a->rs2, true);
    decode_save_opc(ctx, 0);
    gen_helper_tlb_flush(tcg_env);
    if (a->rs1 != 0) {
        facts_address_only(ctx, a->rs1, 0);
    }
    return true;
#endif
    return false;
}

static bool trans_sfence_w_inval(DisasContext *ctx, arg_sfence_w_inval *a)
{
    REQUIRE_SVINVAL(ctx);
    REQUIRE_EXT(ctx, RVS);
    /* Do nothing currently */
    return true;
}

static bool trans_sfence_inval_ir(DisasContext *ctx, arg_sfence_inval_ir *a)
{
    REQUIRE_SVINVAL(ctx);
    REQUIRE_EXT(ctx, RVS);
    /* Do nothing currently */
    return true;
}

static bool trans_hinval_vvma(DisasContext *ctx, arg_hinval_vvma *a)
{
    REQUIRE_SVINVAL(ctx);
    /* Do the same as hfence.vvma currently */
    REQUIRE_EXT(ctx, RVH);
#ifndef CONFIG_USER_ONLY
    /*
     * PLAN 02 §1.2: "A software prefetch, a cache operation by address and a
     * TLB maintenance operation by address carry a synthesized effective
     * address"
     */
    facts_tlb(a->rs1, a->rs2, true);
    decode_save_opc(ctx, 0);
    gen_helper_hyp_tlb_flush(tcg_env);
    if (a->rs1 != 0) {
        facts_address_only(ctx, a->rs1, 0);
    }
    return true;
#endif
    return false;
}

static bool trans_hinval_gvma(DisasContext *ctx, arg_hinval_gvma *a)
{
    REQUIRE_SVINVAL(ctx);
    /* Do the same as hfence.gvma currently */
    REQUIRE_EXT(ctx, RVH);
#ifndef CONFIG_USER_ONLY
    /*
     * rs1 holds a guest-physical address: a source, and no virtual address.
     * PLAN 02 §1.2: "An operation with no address (by ASID, by set,
     * whole-structure) carries none."
     */
    facts_tlb(a->rs1, a->rs2, false);
    decode_save_opc(ctx, 0);
    gen_helper_hyp_gvma_tlb_flush(tcg_env);
    return true;
#endif
    return false;
}
