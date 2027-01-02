/*
 * RISC-V translation routines for the RISC-V privileged instructions.
 *
 * Copyright (c) 2016-2017 Sagar Karandikar, sagark@eecs.berkeley.edu
 * Copyright (c) 2018 Peer Adelt, peer.adelt@hni.uni-paderborn.de
 *                    Bastian Koppelmann, kbastian@mail.uni-paderborn.de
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

#define REQUIRE_SMRNMI(ctx) do {     \
    if (!ctx->cfg_ptr->ext_smrnmi) { \
        return false;                \
    }                                \
} while (0)

/*
 * A control register as an operand, and the stated destination that is made
 * of the stated source @from alone, or (@from NULL) of none.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static G_GNUC_UNUSED RegRef facts_csr_ref(int csr)
{
    return (RegRef) { .role = REG_ROLE_SYS, .arch_id = csr,
                      .width = sizeof(target_ulong) };
}

static G_GNUC_UNUSED void facts_made_of(const RegRef *r, const RegRef *from)
{
    InsnFactsCtx *facts = tcg_ctx->insn_facts;
    InsnFactsMask src = {};

    if (from) {
        facts_src(&src, from->role, from->arch_id);
    }
    insn_facts_only(facts, insn_facts_index(facts, true, r->role, r->arch_id),
                    &src, NULL);
}

/*
 * ECALL and EBREAK, which trap: where the machine is the traced one they
 * leave their address, their cause and the value that goes with it in the
 * registers of the mode the trap is taken to, the hypervisor extension's
 * among them, and mstatus keeps what the trap does not move of it.  The mode
 * is M, or from a mode below it S where the cause is delegated when the trap
 * is taken: a register of either may keep its old value then.
 * PLAN 02 §3.2: "The instruction retires and ends its block; its own
 * architectural writes (x86 `SYSCALL` writes RCX and R11) are its
 * destinations in either mode."
 */
static void facts_trap(DisasContext *ctx)
{
    /*
     * PLAN 03 §P1: "`syscall`/`svc`/`ecall`/`int n` and every unconditional
     * trap are `SYSCALL`"
     */
    insn_facts_branch(tcg_ctx->insn_facts, KIND_SYSCALL, 0, 0, false);
#ifndef CONFIG_USER_ONLY
    static const struct {
        int csr;
        bool supervisor, hypervisor;
    } trap[] = {
        { CSR_MEPC }, { CSR_MCAUSE }, { CSR_MTVAL },
        { CSR_MTVAL2, false, true }, { CSR_MTINST, false, true },
        { CSR_SEPC, true }, { CSR_SCAUSE, true }, { CSR_STVAL, true },
        { CSR_HTVAL, true, true }, { CSR_HTINST, true, true },
    };
    InsnFactsCtx *facts = tcg_ctx->insn_facts;
    const RegRef pc = { .role = REG_ROLE_PC, .arch_id = INSN_FACTS_REG_pc };
    const RegRef mstatus = facts_csr_ref(CSR_MSTATUS);
    bool either = ctx->priv != PRV_M && has_ext(ctx, RVS);

    insn_facts_operands(facts, &pc, 1, &mstatus, 1);
    insn_facts_operands(facts, &mstatus, 1, NULL, 0);
    facts_made_of(&mstatus, &mstatus);
    for (int i = 0; i < ARRAY_SIZE(trap); i++) {
        RegRef r = facts_csr_ref(trap[i].csr);
        InsnFactsMask src = {};

        if ((trap[i].supervisor && !either) ||
            (trap[i].hypervisor && !has_ext(ctx, RVH))) {
            continue;
        }
        insn_facts_operands(facts, &r, either, &r, 1);
        if (either) {
            facts_src(&src, r.role, r.arch_id);
        }
        if (trap[i].csr == CSR_MEPC || trap[i].csr == CSR_SEPC) {
            facts_src(&src, pc.role, pc.arch_id);
        }
        insn_facts_only(facts, insn_facts_index(facts, true, r.role,
                                                r.arch_id), &src, NULL);
    }
#endif
}

static bool trans_ecall(DisasContext *ctx, arg_ecall *a)
{
    facts_trap(ctx);
    /* always generates U-level ECALL, fixed in do_interrupt handler */
    generate_exception(ctx, RISCV_EXCP_U_ECALL);
    return true;
}

static bool trans_ebreak(DisasContext *ctx, arg_ebreak *a)
{
    target_ulong    ebreak_addr = ctx->base.pc_next;
    target_ulong    pre_addr = ebreak_addr - 4;
    target_ulong    post_addr = ebreak_addr + 4;
    uint32_t pre    = 0;
    uint32_t ebreak = 0;
    uint32_t post   = 0;

    facts_trap(ctx);

    /*
     * The RISC-V semihosting spec specifies the following
     * three-instruction sequence to flag a semihosting call:
     *
     *      slli zero, zero, 0x1f       0x01f01013
     *      ebreak                      0x00100073
     *      srai zero, zero, 0x7        0x40705013
     *
     * The two shift operations on the zero register are no-ops, used
     * here to signify a semihosting exception, rather than a breakpoint.
     *
     * Uncompressed instructions are required so that the sequence is easy
     * to validate.
     *
     * The three instructions are required to lie in the same page so
     * that no exception will be raised when fetching them.
     */

    if (semihosting_enabled(ctx->priv == PRV_U) &&
        (pre_addr & TARGET_PAGE_MASK) == (post_addr & TARGET_PAGE_MASK)) {
        pre    = opcode_at(&ctx->base, pre_addr);
        ebreak = opcode_at(&ctx->base, ebreak_addr);
        post   = opcode_at(&ctx->base, post_addr);
    }

    if (pre == 0x01f01013 && ebreak == 0x00100073 && post == 0x40705013) {
        generate_exception(ctx, RISCV_EXCP_SEMIHOST);
    } else {
        tcg_gen_st_tl(tcg_constant_tl(ebreak_addr), tcg_env,
                      offsetof(CPURISCVState, badaddr));
        generate_exception(ctx, RISCV_EXCP_BREAKPOINT);
    }
    return true;
}

static bool trans_sctrclr(DisasContext *ctx, arg_sctrclr *a)
{
#ifndef CONFIG_USER_ONLY
    if (ctx->cfg_ptr->ext_smctr || ctx->cfg_ptr->ext_ssctr) {
        gen_helper_ctr_clear(tcg_env);
        return true;
    }
#endif
    return false;
}

static bool trans_uret(DisasContext *ctx, arg_uret *a)
{
    return false;
}

static bool trans_sret(DisasContext *ctx, arg_sret *a)
{
    /*
     * PLAN 03 §P1: "`eret`/`sret`/`mret`/`iret`/`sysret`/ `sysexit` are
     * `ERET`"
     */
    insn_facts_branch(tcg_ctx->insn_facts, KIND_ERET, 0, 0, false);
#ifndef CONFIG_USER_ONLY
    if (has_ext(ctx, RVS)) {
        const RegRef mstatus = facts_csr_ref(CSR_MSTATUS);
        const RegRef hstatus = facts_csr_ref(CSR_HSTATUS);

        /*
         * The status is restored from its own fields, and so is the one that
         * says whether a hypervisor returns to a guest; sepc is where the
         * return goes.
         * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as
         * a missing one"
         */
        facts_made_of(&mstatus, &mstatus);
        if (has_ext(ctx, RVH) && !ctx->virt_enabled) {
            insn_facts_operands(tcg_ctx->insn_facts, &hstatus, 1, &hstatus, 1);
            facts_made_of(&hstatus, &hstatus);
        }
        decode_save_opc(ctx, 0);
        translator_io_start(&ctx->base);
        gen_update_pc(ctx, 0);
        gen_helper_sret(cpu_pc, tcg_env);
        exit_tb(ctx); /* no chaining */
        ctx->base.is_jmp = DISAS_NORETURN;
    } else {
        return false;
    }
    return true;
#else
    return false;
#endif
}

static bool trans_mret(DisasContext *ctx, arg_mret *a)
{
    /*
     * PLAN 03 §P1: "`eret`/`sret`/`mret`/`iret`/`sysret`/ `sysexit` are
     * `ERET`"
     */
    insn_facts_branch(tcg_ctx->insn_facts, KIND_ERET, 0, 0, false);
#ifndef CONFIG_USER_ONLY
    const RegRef mstatus = facts_csr_ref(CSR_MSTATUS);

    /*
     * The status is restored from its own fields; mepc is where the return
     * goes.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
     * missing one"
     */
    facts_made_of(&mstatus, &mstatus);
    decode_save_opc(ctx, 0);
    translator_io_start(&ctx->base);
    gen_update_pc(ctx, 0);
    gen_helper_mret(cpu_pc, tcg_env);
    exit_tb(ctx); /* no chaining */
    ctx->base.is_jmp = DISAS_NORETURN;
    return true;
#else
    return false;
#endif
}

static bool trans_mnret(DisasContext *ctx, arg_mnret *a)
{
    /*
     * PLAN 03 §P1: "`eret`/`sret`/`mret`/`iret`/`sysret`/ `sysexit` are
     * `ERET`"
     */
    insn_facts_branch(tcg_ctx->insn_facts, KIND_ERET, 0, 0, false);
#ifndef CONFIG_USER_ONLY
    REQUIRE_SMRNMI(ctx);
    const RegRef mnstatus = facts_csr_ref(CSR_MNSTATUS);
    const RegRef mstatus = facts_csr_ref(CSR_MSTATUS);
    InsnFactsMask src = {};

    /*
     * The mode returned to, which mnstatus has, decides what mstatus keeps;
     * mnepc is where the return goes.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
     * missing one"
     */
    facts_made_of(&mnstatus, &mnstatus);
    facts_src(&src, mnstatus.role, mnstatus.arch_id);
    facts_src(&src, mstatus.role, mstatus.arch_id);
    insn_facts_only(tcg_ctx->insn_facts,
                    insn_facts_index(tcg_ctx->insn_facts, true, mstatus.role,
                                     mstatus.arch_id), &src, NULL);
    decode_save_opc(ctx, 0);
    gen_helper_mnret(cpu_pc, tcg_env);
    /*
     * PLAN lessons §2: "RISC-V instruction-count trigger arms a past deadline
     * and miscounts privilege"
     * A block's exit is where its instruction retires, and the trigger matches
     * there.
     */
    exit_tb(ctx); /* no chaining */
    ctx->base.is_jmp = DISAS_NORETURN;
    return true;
#else
    return false;
#endif
}

static bool trans_wfi(DisasContext *ctx, arg_wfi *a)
{
#ifndef CONFIG_USER_ONLY
    decode_save_opc(ctx, 0);
    gen_update_pc(ctx, ctx->cur_insn_len);
    gen_helper_wfi(tcg_env);
    return true;
#else
    return false;
#endif
}

static bool trans_sfence_vma(DisasContext *ctx, arg_sfence_vma *a)
{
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
