/*
 * MIPS internal definitions and helpers (TCG accelerator)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#ifndef MIPS_TCG_INTERNAL_H
#define MIPS_TCG_INTERNAL_H

#include "tcg/tcg.h"
#include "exec/memattrs.h"
#include "hw/core/cpu.h"
#include "cpu.h"

void mips_tcg_init(void);

/*
 * The registers LWM and SWM move, in the order they move them: the helpers
 * move them and the translator states them.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside a
 * helper, invisible to the op-walk"
 */
extern const int multiple_regs[9];
void mips_translate_code(CPUState *cs, TranslationBlock *tb,
                         int *max_insns, vaddr pc, void *host_pc);

void mips_cpu_synchronize_from_tb(CPUState *cs, const TranslationBlock *tb);
G_NORETURN void mips_cpu_do_unaligned_access(CPUState *cpu, vaddr addr,
                                             MMUAccessType access_type, int mmu_idx,
                                             uintptr_t retaddr);
void mips_restore_state_to_opc(CPUState *cs,
                               const TranslationBlock *tb,
                               const uint64_t *data);

const char *mips_exception_name(int32_t exception);

G_NORETURN void do_raise_exception_err(CPUMIPSState *env, uint32_t exception,
                                       int error_code, uintptr_t pc);

static inline G_NORETURN
void do_raise_exception(CPUMIPSState *env,
                        uint32_t exception,
                        uintptr_t pc)
{
    do_raise_exception_err(env, exception, 0, pc);
}

#if !defined(CONFIG_USER_ONLY)

void mips_cpu_do_interrupt(CPUState *cpu);
bool mips_cpu_exec_interrupt(CPUState *cpu, int int_req);

void mmu_init(CPUMIPSState *env, const mips_def_t *def);

uint32_t compute_pagemask(uint32_t val);

void r4k_invalidate_tlb(CPUMIPSState *env, int idx, int use_extra);
uint32_t cpu_mips_get_random(CPUMIPSState *env);
/* PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`" */
bool mips_cp0_value(CPUMIPSState *env, unsigned int at, uint64_t *value);

bool mips_io_recompile_replay_branch(CPUState *cs, const TranslationBlock *tb);

hwaddr cpu_mips_translate_address(CPUMIPSState *env, target_ulong address,
                                  MMUAccessType access_type, uintptr_t retaddr);
void mips_cpu_do_transaction_failed(CPUState *cs, hwaddr physaddr,
                                    vaddr addr, unsigned size,
                                    MMUAccessType access_type,
                                    int mmu_idx, MemTxAttrs attrs,
                                    MemTxResult response, uintptr_t retaddr);
void cpu_mips_tlb_flush(CPUMIPSState *env);

bool mips_cpu_tlb_fill(CPUState *cs, vaddr address, int size,
                       MMUAccessType access_type, int mmu_idx,
                       bool probe, uintptr_t retaddr);
/*
 * PLAN 04 §2.4: "One `TCGCPUOps` hook per fact; `plugins/api.c` wraps each"
 */
bool mips_probe_translate(CPUState *cs, vaddr addr, MMUAccessType access,
                          unsigned int priv, hwaddr *paddr, int *prot,
                          MemTxAttrs *attrs);
bool mips_probe_translate_idx(CPUState *cs, vaddr addr, MMUAccessType access,
                              int mmu_idx, hwaddr *paddr, int *prot,
                              MemTxAttrs *attrs);
bool mips_debug_translate(CPUState *cs, vaddr addr, unsigned int priv,
                          hwaddr *paddr, MemTxAttrs *attrs);
void mips_walk_page_tables(CPUState *cs, uint64_t root,
                           void (*leaf)(uint64_t vaddr, uint64_t size,
                                        unsigned int perms, bool has_ppage,
                                        uint64_t ppage, void *opaque),
                           void *opaque);

void mips_semihosting(CPUMIPSState *env);

#endif /* !CONFIG_USER_ONLY */

#endif
