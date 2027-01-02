/*
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * plugin-gen.h - TCG-dependent definitions for generating plugin code
 *
 * This header should be included only from plugin.c and C files that emit
 * TCG code.
 */
#ifndef QEMU_PLUGIN_GEN_H
#define QEMU_PLUGIN_GEN_H

#include "tcg/tcg.h"

struct DisasContextBase;

#ifdef CONFIG_PLUGIN

bool plugin_gen_tb_start(CPUState *cpu, const struct DisasContextBase *db);
void plugin_gen_tb_end(CPUState *cpu, size_t num_insns);
void plugin_gen_insn_start(CPUState *cpu, const struct DisasContextBase *db);
void plugin_gen_insn_end(void);

void plugin_gen_disable_mem_helpers(void);

/*
 * The decode-statement collector's part of a plugin translation
 * (accel/tcg/insn-facts.c).
 * PLAN 04 §2.1: "`InsnFactsCtx` hangs off `TCGContext` (allocated on first
 * translation, reused, never a thread-local)"
 * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of the
 * instruction just translated"
 * PLAN 04 §2.1: "runs the same translator in decode-only mode
 * (`CF_NO_GOTO_TB`, no code generation retained, no execution)"
 *
 * insn_facts_tb_start: a translation begins; @translating says a plugin
 * translates it.  Returns true when it is a decode-only translation, which
 * collects statements whether or not a plugin translates.
 * insn_facts_tb_end: the instructions are in; returns whether the plugin's
 * translation callback runs (it does not for a decode-only translation).
 * insn_facts_tb_done: the translation's facts are no longer served.
 */
bool insn_facts_tb_start(const struct DisasContextBase *db, bool translating);
bool insn_facts_tb_end(size_t num_insns);
void insn_facts_tb_done(void);

#else /* !CONFIG_PLUGIN */

static inline
bool plugin_gen_tb_start(CPUState *cpu, const struct DisasContextBase *db)
{
    return false;
}

static inline
void plugin_gen_insn_start(CPUState *cpu, const struct DisasContextBase *db)
{ }

static inline void plugin_gen_insn_end(void)
{ }

static inline void plugin_gen_tb_end(CPUState *cpu, size_t num_insns)
{ }

static inline void plugin_gen_disable_mem_helpers(void)
{ }

#endif /* CONFIG_PLUGIN */

#endif /* QEMU_PLUGIN_GEN_H */

