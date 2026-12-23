/*
 * RISC-V translation routines for the RVXI Base Integer Instruction Set.
 *
 * Copyright (c) 2020 Western Digital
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

/*
 * A hypervisor load or store reaches memory inside its helper: one position
 * of @width bytes at the address in rs1.  The load fills rd; the store's data
 * is rs2.  The registers are stated here, ahead of the generator that consumes
 * them and in its order.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside a
 * helper, invisible to the op-walk"
 */
static void facts_hlv(DisasContext *ctx, int rd, int rs1, unsigned int width)
{
    InsnFactsMask addr = {}, loaded = {};

    facts_gpr_read(ctx, rs1);
    facts_src(&addr, REG_ROLE_GPR, rs1);
    insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_LOAD, width, &addr,
                             NULL, 0);
    facts_gpr_write(ctx, rd);
    insn_facts_mask_set(&loaded, 0);
    insn_facts_dep(tcg_ctx->insn_facts,
                   insn_facts_index(tcg_ctx->insn_facts, true, REG_ROLE_GPR,
                                    rd),
                   NULL, &loaded);
}

static void facts_hsv(DisasContext *ctx, int rs1, int rs2, unsigned int width)
{
    InsnFactsMask addr = {}, data = {};

    facts_gpr_read(ctx, rs1);
    facts_gpr_read(ctx, rs2);
    facts_src(&addr, REG_ROLE_GPR, rs1);
    facts_src(&data, REG_ROLE_GPR, rs2);
    insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_STORE, width, &addr,
                             &data, 0);
}

#ifdef CONFIG_USER_ONLY
#define do_hlv(ctx, a, func)  false
#define do_hsv(ctx, a, func)  false
#else
static void gen_helper_hyp_hlv_b(TCGv r, TCGv_env e, TCGv a)
{
    gen_helper_hyp_hlv_bu(r, e, a);
    tcg_gen_ext8s_tl(r, r);
}

static void gen_helper_hyp_hlv_h(TCGv r, TCGv_env e, TCGv a)
{
    gen_helper_hyp_hlv_hu(r, e, a);
    tcg_gen_ext16s_tl(r, r);
}

static void gen_helper_hyp_hlv_w(TCGv r, TCGv_env e, TCGv a)
{
    gen_helper_hyp_hlv_wu(r, e, a);
    tcg_gen_ext32s_tl(r, r);
}

static bool do_hlv(DisasContext *ctx, arg_r2 *a,
                   void (*func)(TCGv, TCGv_env, TCGv))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv addr = get_gpr(ctx, a->rs1, EXT_NONE);

    decode_save_opc(ctx, 0);
    func(dest, tcg_env, addr);
    gen_set_gpr(ctx, a->rd, dest);
    return true;
}

static bool do_hsv(DisasContext *ctx, arg_r2_s *a,
                   void (*func)(TCGv_env, TCGv, TCGv))
{
    TCGv addr = get_gpr(ctx, a->rs1, EXT_NONE);
    TCGv data = get_gpr(ctx, a->rs2, EXT_NONE);

    decode_save_opc(ctx, 0);
    func(tcg_env, addr, data);
    return true;
}
#endif /* CONFIG_USER_ONLY */

static bool trans_hlv_b(DisasContext *ctx, arg_hlv_b *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 1);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_b);
}

static bool trans_hlv_h(DisasContext *ctx, arg_hlv_h *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 2);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_h);
}

static bool trans_hlv_w(DisasContext *ctx, arg_hlv_w *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 4);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_w);
}

static bool trans_hlv_bu(DisasContext *ctx, arg_hlv_bu *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 1);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_bu);
}

static bool trans_hlv_hu(DisasContext *ctx, arg_hlv_hu *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 2);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_hu);
}

static bool trans_hsv_b(DisasContext *ctx, arg_hsv_b *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hsv(ctx, a->rs1, a->rs2, 1);
    return do_hsv(ctx, a, gen_helper_hyp_hsv_b);
}

static bool trans_hsv_h(DisasContext *ctx, arg_hsv_h *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hsv(ctx, a->rs1, a->rs2, 2);
    return do_hsv(ctx, a, gen_helper_hyp_hsv_h);
}

static bool trans_hsv_w(DisasContext *ctx, arg_hsv_w *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hsv(ctx, a->rs1, a->rs2, 4);
    return do_hsv(ctx, a, gen_helper_hyp_hsv_w);
}

static bool trans_hlv_wu(DisasContext *ctx, arg_hlv_wu *a)
{
    REQUIRE_64BIT(ctx);
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 4);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_wu);
}

static bool trans_hlv_d(DisasContext *ctx, arg_hlv_d *a)
{
    REQUIRE_64BIT(ctx);
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 8);
    return do_hlv(ctx, a, gen_helper_hyp_hlv_d);
}

static bool trans_hsv_d(DisasContext *ctx, arg_hsv_d *a)
{
    REQUIRE_64BIT(ctx);
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hsv(ctx, a->rs1, a->rs2, 8);
    return do_hsv(ctx, a, gen_helper_hyp_hsv_d);
}

static bool trans_hlvx_hu(DisasContext *ctx, arg_hlvx_hu *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 2);
    return do_hlv(ctx, a, gen_helper_hyp_hlvx_hu);
}

static bool trans_hlvx_wu(DisasContext *ctx, arg_hlvx_wu *a)
{
    REQUIRE_EXT(ctx, RVH);
    /* PLAN 04 §2.1: "one load or store position the instruction performs" */
    facts_hlv(ctx, a->rd, a->rs1, 4);
    return do_hlv(ctx, a, gen_helper_hyp_hlvx_wu);
}

static bool trans_hfence_gvma(DisasContext *ctx, arg_sfence_vma *a)
{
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

static bool trans_hfence_vvma(DisasContext *ctx, arg_sfence_vma *a)
{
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
