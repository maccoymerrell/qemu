/*
 * QEMU MIPS interrupt support
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "hw/irq.h"
#include "system/kvm.h"
#include "kvm_mips.h"
/*
 * PLAN 04 §2.5: "**Interrupt-line replay**: externally caused changes to
 * Arm `irq_line_state`, RISC-V `mip`, MIPS `Cause.IP7..2`"
 */
#include "qemu/plugin.h"

static void cpu_mips_irq_request(void *opaque, int irq, int level);

/*
 * PLAN 04 §2.5: "externally caused changes to Arm `irq_line_state`, RISC-V
 * `mip`, MIPS `Cause.IP7..2` during a session are logged outside the
 * snapshot and re-applied over the restore; the guest's own writes roll
 * back."
 * The change of a line set aside, made once the session has ended.
 */
static void mips_spec_replay_irq(CPUState *cs, uint64_t irq, uint64_t level)
{
    cpu_mips_irq_request(MIPS_CPU(cs), irq, level);
}

static void cpu_mips_irq_request(void *opaque, int irq, int level)
{
    MIPSCPU *cpu = opaque;
    CPUMIPSState *env = &cpu->env;
    CPUState *cs = CPU(cpu);

    if (irq < 0 || irq > 7) {
        return;
    }

    BQL_LOCK_GUARD();

    /*
     * PLAN 04 §2.5: "externally caused changes to Arm `irq_line_state`,
     * RISC-V `mip`, MIPS `Cause.IP7..2` during a session are logged outside
     * the snapshot and re-applied over the restore"
     * A line a device or another processor moves while this one's
     * wrong-path session is open is set aside whole, its bit of Cause
     * with it: the bit is within the snapshot.
     */
    if (cpu_plugin_spec_defer_line(cs, mips_spec_replay_irq, irq, level)) {
        return;
    }

    if (level) {
        env->CP0_Cause |= 1 << (irq + CP0Ca_IP);
    } else {
        env->CP0_Cause &= ~(1 << (irq + CP0Ca_IP));
    }

    if (kvm_enabled() && (irq == 2 || irq == 3)) {
        kvm_mips_set_interrupt(cpu, irq, level);
    }

    /*
     * PLAN 04 §2.5: "Each applies the architectural-register half (rolled
     * back) and skips the device half."
     * What comes this far in a session is its own instruction's: a
     * software interrupt it wrote into Cause, the timer's line as its
     * write of Compare lowers it or its read of Count finds it due.  The
     * bit of Cause goes back with the rest; the processor's interrupt
     * request is not the session's to raise or to lower.
     */
    if (cpu_plugin_spec_mode(cs)) {
        return;
    }
    if (env->CP0_Cause & CP0Ca_IP_mask) {
        cpu_interrupt(cs, CPU_INTERRUPT_HARD);
    } else {
        cpu_reset_interrupt(cs, CPU_INTERRUPT_HARD);
    }
}

void cpu_mips_irq_init_cpu(MIPSCPU *cpu)
{
    CPUMIPSState *env = &cpu->env;
    qemu_irq *qi;
    int i;

    qi = qemu_allocate_irqs(cpu_mips_irq_request, cpu, 8);
    for (i = 0; i < 8; i++) {
        env->irq[i] = qi[i];
    }
    g_free(qi);
}

void cpu_mips_soft_irq(CPUMIPSState *env, int irq, int level)
{
    if (irq < 0 || irq > 2) {
        return;
    }

    qemu_set_irq(env->irq[irq], level);
}
