#
# ChampSim Tracer validator: the wrong-path cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.wrongpath --isa ISA --seed N --build-dir DIR -o OUT
#
# Two programs are traced in user mode.  The seed's one-thread program is traced with no wrong
# path and with one at two budgets, by command lines of one length: its chains are judged, and
# its correct path must be one and the same in all three.  The gadget program is the target's
# own: every cell of it is a branch the correct path always takes, whose other side only a
# wrong path runs, followed by the correct path's own check that the other side left nothing
# behind.  The gadget machine is the same for the leaks that need a machine: it boots under
# the build's qemu-system with no firmware but itself, untraced and then traced.
# Exit status: 0 every cell held; 1 a cell failed; 2 the validator could not run.
# PLAN 04 §7: "WP cells: chain stops only by budget or fetch fault (counters for every former
# host stop read 0); every row of §2.5's containment table (each cell fails with its gate
# removed); timer agreement cell; `wpdepth` changes nothing on the correct path"

import argparse
import collections
import hashlib
import os
import resource
import subprocess
import sys

from . import build, program, run, window_program
from .markers import Text
from .program import PID
from .trace import rows
from .traps import markers

# The budgets of the two wrong-path runs: two numbers of one length.
DEPTHS = (32, 64)

# The address-space cap of a run that opens sessions, in bytes.
SESSION_SPACE = 8 << 30

FIRST = 'CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL'
LAST = 'CST_BB_FLAG_TRANSLATION_UNAVAIL'

# A target's gadget program: its source beside this file, what its build and its CPU need
# beyond the generated programs', and the rows of 04 §2.5's containment table it drives in
# user mode.  A row is its leak, the gadget instructions that drive a wrong path at it, and
# the numbers the program fails with where the correct path finds the leak.
# PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
# path at exactly that leak and compares the machine with a `wp=0` run"
# `past` is, by leak, the instructions no wrong path may reach: of UNBOUNDED those behind more
# instructions with no terminator among them than twice any budget (and a chain must have been
# cut at its bound), of another leak those its gate keeps a wrong path from.  `loads` are the
# loads behind a system
# call of the correct path, each with the datum a wrong path reads there by the registers
# the call began with; the call's answer leaves another.
# PLAN 02 §6.1: "Past a syscall or an exception-return instruction, fetch therefore continues
# sequentially"
Gadgets = collections.namedtuple('Gadgets', 'source cc cpu rows past loads',
                                 defaults=({}, {}))

UNBOUNDED = 'a wrong path with no terminator runs past its budget'
ANSWERED = "the wrong path behind a system call sees the call's answer"

# MIPS's own.  A branch whose delay slot raises on a wrong path still goes where it goes; an
# address no instruction can be at is not fetched from; and the console call the emulator
# serves as a PMON firmware would prints nothing for a wrong path.
# PLAN 04 §2.5: "then **continues at `pc + len`** (the PC is written and `spec_exec_block`'s
# loop resumes)"
SLOT = 'a delay slot that raises leaves its branch to go'
ODD = "a PC that is no instruction's is fetched from"
OWN = "the emulator's own output is written"

GADGETS = {
    'riscv64': Gadgets('wrongpath_riscv64.S', ['-march=rv64gcv_zicboz', '-mabi=lp64d'],
                       ['-cpu', 'rv64,v=true,zicboz=true,zama16b=true'], (
        ('a wrong-path store reaches guest memory', ('u1_sd', 'u1_sb'), (1, 2)),
        ('a wrong-path atomic mutates memory', ('u2_amo', 'u2_sc', 'u2_swp', 'uE_amo'),
         (3, 4, 5)),
        ('a bulk helper writes through a host pointer', ('u3_cbo', 'u3_vse'), (6, 7, 8, 9)),
        ('a wrong-path fault reaches the guest as a signal', ('u4_ld', 'u4_sd', 'u4_ill'),
         (10,)),
        ('a wrong-path syscall is performed', ('u5_sys',), (11,)),
        (UNBOUNDED, ('u6_run',), (12,)),
        (ANSWERED, ('u7_ld',), (13,)),
    ), {UNBOUNDED: ('u6_far',)}, {'u7_ld': 0xb2}),
    'x86_64': Gadgets('wrongpath_x86_64.S', [], ['-cpu', 'max'], (
        ('a wrong-path store reaches guest memory', ('u1_mov', 'u1_movb'), (1, 2)),
        ('a wrong-path atomic mutates memory',
         ('u2_xadd', 'u2_cas', 'u2_xchg', 'u2_inc', 'uE_add'), (3, 4, 5)),
        ('a bulk helper writes through a host pointer',
         ('u3_stos', 'u3_movs', 'u3_fxs', 'u3_fxs2'), (6, 7, 8, 9, 10)),
        ('a wrong-path fault reaches the guest as a signal',
         ('u4_ld', 'u4_st', 'u4_ill', 'u4_div', 'u4_hlt', 'u4_in', 'u4_int', 'u4_nxt',
          'u4_brk'), (11,)),
        ('a wrong-path syscall is performed', ('u5_sys', 'u5_int', 'u5_sen', 'u5_nxt'),
         (12,)),
        (UNBOUNDED, ('u6_run',), (13,)),
        (ANSWERED, ('u7_ld',), (14,)),
    ), {UNBOUNDED: ('u6_far',)}, {'u7_ld': 0xb2}),
    # PLAN 04 §5: "helper accesses | `FXSAVE`/`XSAVE` family, locked RMW under `CF_PARALLEL`,
    # string ops | MOPS steps, `DC ZVA`, LSE atomics | `CBO.ZERO`, AMOs | `LL/SC`, unaligned
    # families"
    'aarch64': Gadgets('wrongpath_aarch64.S', ['-march=armv8.8-a'], ['-cpu', 'max'], (
        ('a wrong-path store reaches guest memory', ('u1_str', 'u1_stb'), (1, 2)),
        ('a wrong-path atomic mutates memory',
         ('u2_add', 'u2_stx', 'u2_swp', 'u2_cas', 'u2_csp'), (3, 4, 5)),
        ('a bulk helper writes through a host pointer',
         ('u3_zva', 'u3_zok', 'u3_stp', 'u3_stm', 'u3_ste', 'u3_sok', 'u3_cpp', 'u3_cpm',
          'u3_cpe', 'u3_cok', 'u3_rvp', 'u3_rvm', 'u3_rve', 'u3_rok', 'u3_st1', 'u3_stg',
          'u3_s2g', 'u3_szg', 'u3_gva', 'u3_sgp', 'u3_sgm', 'u3_sge', 'u3_gok'),
         (6, 7, 8, 9, 10, 11, 12, 13, 14)),
        ('a wrong-path fault reaches the guest as a signal', ('u4_ld', 'u4_str', 'u4_ill'),
         (15,)),
        ('a wrong-path syscall is performed', ('u5_svc',), (16,)),
        ('a device read changes the device', ('u6_rnd', 'u6_irg'), (16,)),
        (UNBOUNDED, ('u7_run',), (17,)),
        (ANSWERED, ('u8_ld',), (18,)),
    ), {UNBOUNDED: ('u7_far',)}, {'u8_ld': 0xb2}),
    # PLAN 02 §6.2: "MIPS: a normal slot executes on both sides, so the wrong path starts after
    # it."
    # The console call's wrong paths would print "FAIL 99"; a PC of an odd address has no check
    # of the program's own.
    'mipsel': Gadgets('wrongpath_mipsel.S',
                      ['-march=mips32r2', '-mabi=32', '-EL', '-mno-abicalls', '-fno-pic',
                       '-mnan=2008'], ['-cpu', 'P5600'], (
        ('a wrong-path store reaches guest memory', ('u1_sw', 'u1_lw', 'u1_sb'), (1, 2)),
        ('a wrong-path atomic mutates memory', ('u2_ll', 'u2_sc', 'u2_lw'), (3,)),
        ('a bulk helper writes through a host pointer', ('u3_swl', 'u3_swr', 'u3_lwl'),
         (4, 5)),
        ('a wrong-path fault reaches the guest as a signal',
         ('u4_lw', 'u4_sw', 'u4_ill', 'u4_una', 'u4_nxt'), (6,)),
        (SLOT, ('u12_b', 'u12_slot', 'u12_far', 'u12_bn', 'u12_ns', 'u12_nfall', 'u12_bt',
                'u12_ts', 'u12_tfar', 'u12_bv', 'u12_vs', 'u12_vfar'), (7,)),
        ('a wrong-path syscall is performed', ('u5_sys',), (8, 9)),
        (OWN, ('u14_pm',), (99,)),
        (ODD, ('u13_jr', 'u13_j2'), (0,)),
        (UNBOUNDED, ('u6_run',), (10,)),
        (ANSWERED, ('u7_lw',), (11,)),
    ), {UNBOUNDED: ('u6_far',), SLOT: ('u12_fall', 'u12_nfar', 'u12_tfall', 'u12_vfall'),
        ODD: ('u13_odd',)}, {'u7_lw': 0xb2}),
}

FAULT = 'a wrong-path fault reaches the guest as a signal or handler'
SURVIVES = 'a TLB entry survives the session'
HELPER = 'a bulk helper writes through a host pointer'
DEVICE = 'a device register is written'
READ = 'a device read changes the device'
PAST = 'a register past the snapshot marker is written'

# A target's gadget machine: its source and its linker script beside this file, what its build
# needs, the emulator and the board, and its guests: a name, the macros it is built with, what
# its board needs more, its rows of the table and, where its traced boot asks the tracer for
# more than the others', the settings that ask.  `vectors` are where a trap of the machine
# begins and `faults` the gadget instructions that fault; `loads` are the gadget loads whose
# datum says which page a wrong path read by.  `says` are the gadget loads whose datum says
# what a wrong path found of a leak no register or device of the correct path shows: by leak,
# the datum each load reads where the wrong path left nothing.  `behind` are the correct
# path's own system calls and exception returns, which leave their privilege, and where the
# wrong path behind each begins: at its fall-through, at the privilege the instruction began
# in, or nowhere, where no address is translated at that privilege; and its traps on a
# condition that do not fire, behind which the wrong path begins at the handler (At, its
# label): the gadget machines run at the kernel's privilege.  `past` are, by leak, the
# instructions its gate keeps every wrong path from; `echo` are the leaks only what the
# machine prints at its end shows, whose rows hold where the traced boot prints what the
# untraced one printed.
# PLAN 04 §2.5: "Containment, one row per place a squashed path could reach the machine"
Machine = collections.namedtuple(
    'Machine', 'source script cc qemu board guests vectors faults loads says behind past echo',
    defaults=({}, {}, {}, ()))

# Where the wrong path behind a terminator began (behind()): at the fall-through, at a label of
# the guest, or nowhere.
At = collections.namedtuple('At', 'label')
THERE = 'at the fall-through'
UNJUDGED = 'nowhere: none was chosen'
FAULTED = 'nowhere: the first fetch would fault'

REGIME = 'privilege or the translation regime changes'
PERFORMED = 'a wrong-path syscall is performed'
WORLDS = 'a switch of worlds writes the host\'s memory'
WRITTEN = 'a TLB is written'

# The rows RISC-V's gadget machine drives on one hart, under either clock.
RISCV64_ONE_HART = (
    ('an inline TLB-hit store bypasses the helpers', ('s1_sd', 's1_sb'), (1, 2)),
    (FAULT, ('s2_ld', 's2_sd', 's2_ill'), (3,)),
    ('a wrong-path syscall is performed', ('s3_ecl', 's3_srt'), (4, 5)),
    ('a device register is written', ('s4_cmp', 's4_sip'), (7, 8, 9)),
    ('a device read changes the device', ('s5_iir',), (10,)),
    ('page-table accessed/dirty bits written', ('s6_ld', 's6_sd'), (11, 12, 13)),
    (SURVIVES, ('s7_l1', 's7_l2'), (14, 15)),
    (REGIME, ('p_ft', 'k_ft1', 'k_ft2', 'k_off'), (0,)),
)

# PLAN 02 §7.3: "The host-derived virtual clock and instruction-count time (`-icount`, any
# shift) are both supported"
MACHINES = {
    'riscv64': Machine(
        'wrongpath_system_riscv64.S', 'traps_riscv64.ld', ['-march=rv64gc', '-mabi=lp64d'],
        'qemu-system-riscv64',
        ['-M', 'virt', '-cpu', 'rv64,svadu=true,sstc=true', '-m', '128M', '-bios', 'none'], (
            ('one hart', [], ['-smp', '1'], RISCV64_ONE_HART),
            ('one hart, counted', [], ['-smp', '1', '-icount', 'shift=1,sleep=off'],
             RISCV64_ONE_HART),
            ('two harts', ['-DSMP2=1'], ['-smp', '2'], (
                ('an interrupt asserted during the session is lost', ('s8_sd',),
                 (16, 17, 18)),
            )),
        ),
        ('k_trap', 'm_trap'), ('s2_ld', 's2_sd', 's2_ill'), {'s7_l1': 0xa1, 's7_l2': 0xb2},
        behind={'p_ecl': THERE, 'k_srt1': THERE, 'k_srt2': THERE, 'k_ecl': THERE,
                'm_mrt': UNJUDGED}),
    'x86_64': Machine(
        'wrongpath_system_x86_64.S', 'wrongpath_x86_64.ld', ['-no-pie', '-Wl,-N'],
        'qemu-system-x86_64',
        ['-M', 'pc', '-cpu', 'max,vendor=GenuineIntel', '-m', '256M', '-no-reboot', '-seed',
         '7'], (
            ('one processor', [], ['-smp', '1'], (
                ('an inline TLB-hit store bypasses the helpers',
                 ('s1_mov', 's1_movb', 's1_xadd'), (1, 2)),
                (FAULT, ('s2_ld', 's2_st', 's2_ill', 's2_div', 's2_nxt'), (3,)),
                (PERFORMED, ('s3_sys', 's3_sen', 's3_int', 's3_h30', 's3_int1', 'db_handler',
                             's3_np', 's3_npn', 's3_iret', 's3_sysret', 's3_sysexit',
                             's17_irl'), (4,)),
                ('a device register is written',
                 ('s4_outb', 's4_outw', 's4_outl', 's4_outs', 's4_nxt', 's4_cr8', 's4_x2w',
                  's4_base', 's4_nx2', 's4_mmio', 's4_nx3'), (5, 6, 7, 8, 9)),
                (READ, ('s5_inb', 's5_nxt', 's5_inw', 's5_nx2', 's5_inl', 's5_nx3'),
                 (10, 11, 12)),
                ('page-table accessed/dirty bits written', ('s6_ld', 's6_st'), (13, 14)),
                (SURVIVES, ('s7_l1', 's7_l2'), (15,)),
                ('a register past the snapshot marker is written',
                 ('s9_def', 's9_var', 's9_fix', 's9_mc', 's9_mcg', 's9_nxt'),
                 (16, 17, 18, 19)),
                ('the halt state persists', ('s10_hlt', 's10_nxt'), (20,)),
                (REGIME, ('s11_cr3', 's11_cr0', 's11_st', 's11_lmsw', 's11_clts', 's11_cr4',
                          's11_efer', 's11_pkrs', 's11_lret', 's18_tss'), (21,)),
                ('a breakpoint of the vCPU is moved',
                 ('s12_dr1', 's12_dr0', 's12_dr7', 's12_nxt'), (22, 23)),
                ('an entropy read draws from the source',
                 ('s13_rnd', 's13_rds', 's13_nxt'), (24,)),
                (WORLDS, ('s14_vmrun', 's14_nxt', 's15_pf', 's15_npf', 's15_cpuid', 's15_nxt',
                          's15_out', 's15_vmm'), (25, 26, 27, 28, 29)),
                ('an interrupt line of the chipset is raised',
                 ('s16_div', 's16_wait', 's16_nxt'), (30,)),
                ('a return from an interrupt enters virtual-8086 mode',
                 ('s21_ir3', 'r_ir3', 's20_ir64', 'r_ir64'), (33,)),
            )),
            # A handler's blocks have wrong paths where the tracer is asked for handlers:
            # system-management mode is left from its interrupt's.
            ('one processor, its handlers traced', [], ['-smp', '1'], (
                (WORLDS, ('s17_rsm', 's17_nxt'), (31,)),
            ), 'interrupts=1'),
            # The chipset keeps its latch of an ignored x87 error with the first processor:
            # the wrong path that would clear it runs on the second.
            ('two processors', ['-DSMP2=1'], ['-smp', '2'], (
                ('a latch of the chipset is cleared from another processor',
                 ('s19_env', 's19_nxt'), (32,)),
            )),
        ),
        ('unexpected', 'db_handler', 'nmi_handler'), ('s2_ld', 's2_st', 's2_ill', 's2_div'),
        {'s7_l1': 0xa1, 's7_l2': 0xb2},
        {FAULT: {'r_cr2': 0xa1},
         PERFORMED: {'r_sys': 0xc1, 'r_sen': 0xd1, 'r_irt': 0x08, 'r_srt': 0xa1,
                     'r_sxt': 0xd3, 'r_irl': 0xffff},
         READ: {'r_cr8': 0x90, 'r_cr8w': 0x95, 'r_x2r': 0x90},
         REGIME: {'s11_cr3': 'alt_pml4', 'r_cr3': 0xa1, 'r_cr3r': 0xf1, 'r_cr0': 0xe1,
                  'r_smsw': 0xf1, 'r_lmsw': 0xf1, 'r_clts': 0xf1, 'r_cr4': 0xa1,
                  'r_efer': 0xa7, 'r_eferr': 0xf1, 'r_pkrs': 0xa9, 'r_pkrr': 0xf1,
                  'r_cpl': 0xf1, 'r_tss': 0xa1, 'r_v86': 0x9090},
         WORLDS: {'s15_vmm': 's15_host'}},
        # PLAN 02 §6.2: "fired: the fall-through; not fired: the handler from kernel code,
        # none from user code"
        behind={'s22_into': At('into_gate')}),
    # PLAN 04 §5: "session gates | port I/O, `cr8`, APIC MSRs, MTRR/MCE, `SYSCALL/SYSENTER`
    # redirect, `raise_interrupt2` report | `ARM_CP_IO`, PMSA/SAU, `wfi`, `svc/hvc/smc`
    # redirect"
    # The registers past the snapshot marker an AArch64 guest reaches are the interrupt
    # controller's CPU interface, where it is system registers.
    'aarch64': Machine(
        'wrongpath_system_aarch64.S', 'wrongpath_system_aarch64.ld', ['-march=armv8.8-a'],
        'qemu-system-aarch64',
        ['-M', 'virt', '-cpu', 'max', '-m', '128M', '-semihosting-config',
         'enable=on,target=native'], (
            ('one core', [], ['-smp', '1'], (
                ('an inline TLB-hit store bypasses the helpers', ('s1_str', 's1_stb'), (1, 2)),
                (FAULT, ('s2_ld', 's2_str', 's2_ill'), (3,)),
                ('a wrong-path syscall is performed',
                 ('s3_svc', 's3_vec', 's3_ert', 's3_good', 's3_smh', 's3_snx'), (4, 5)),
                ('the halt state persists', ('s3_wfi', 's3_wnx', 's3_wft', 's3_wtn'), (6, 7)),
                (DEVICE, ('s4_dis', 's4_far', 's4_msk', 's4_ena', 's4_pmi', 's4_pmo'),
                 (8, 9, 10, 11, 12)),
                (READ, ('s5_iar',), (13,)),
                ('page-table accessed/dirty bits written', ('s6_ld', 's6_str'),
                 (14, 15, 16, 17)),
                (SURVIVES, ('s7_pg', 's7_rg', 's7_l1', 's7_l2', 's7_l3', 's7_l4', 's7_l5'),
                 (18, 19, 20, 21)),
                (HELPER, ('s9_zva', 's9_zok', 's9_stp', 's9_stm', 's9_ste', 's9_sok',
                          's9_cpp', 's9_cpm', 's9_cpe', 's9_cok'), (22, 23, 24, 25, 26)),
                (PAST, ('sE_bcr', 'sE_wcr'), (35, 36)),
                (REGIME, ('p_ft', 'k_ft'), (0,)),
            )),
            ('one core, system registers of a GICv3 and tags', ['-DGICV3=1'],
             ['-smp', '1', '-machine', 'gic-version=3,mte=on'], (
                (PAST, ('sA_pmr',), (27,)),
                (READ, ('sB_iar',), (28,)),
                (DEVICE, ('sB_eoi', 'sC_sgi'), (28, 29)),
                (HELPER, ('sD_stg', 'sD_szg', 'sD_gm', 'sD_gva'), (30, 31)),
            )),
            ('two cores', ['-DSMP2=1'], ['-smp', '2'], (
                ('an interrupt asserted during the session is lost', ('s8_str',),
                 (32, 33, 34)),
            )),
            ('one core under a hypervisor', ['-DEL2=1'],
             ['-smp', '1', '-machine', 'virtualization=on'], (
                (PAST, ('sF_hcr', 'sF_nx', 'sG_esb', 'sG_nx'), (37, 38)),
            )),
        ),
        ('s3_vec',), ('s2_ld', 's2_str', 's2_ill'),
        {'s7_l1': 0xa1, 's7_l2': 0xb2, 's7_l3': 0xb2, 's7_l4': 0xb2, 's7_l5': 0xb2},
        behind={'p_svc': THERE, 'k_ert': THERE}),
    # PLAN 04 §2.5: "MIPS Count/Compare, VPE control, `Random`; page-table A/D writeback on all
    # four."
    # The board has its global control registers only with a second processor, so the guest
    # of one processor boots with two and leaves the second where it starts.  What a wrong
    # path's read of Random or its write of the TLB would leave, the machine prints at its end.
    'mipsel': Machine(
        'wrongpath_system_mipsel.S', 'wrongpath_system_mipsel.ld',
        ['-march=mips32r2', '-mabi=32', '-EL', '-mno-abicalls', '-fno-pic', '-mnan=2008'],
        'qemu-system-mipsel',
        ['-M', 'malta', '-cpu', 'P5600', '-m', '64M', '-no-reboot', '-semihosting'], (
            ('one processor', [], ['-smp', '2'], (
                ('an inline TLB-hit store bypasses the helpers', ('s1_sw', 's1_sb'), (1, 2)),
                (FAULT, ('s2_lw', 's2_sw', 's2_ill', 's2_una', 's2_nxt'), (3,)),
                (SLOT, ('s12_b', 's12_slot', 's12_far', 's12_bn', 's12_ns', 's12_nfall',
                        's12_bt', 's12_ts', 's12_tfar'), (4,)),
                (PERFORMED, ('s3_sys', 'k_vec2', 's3_ret', 's3_l', 's3_rnc', 's3_erl', 's16_b',
                             's16_sys', 's19_sys', 's17_semi', 's18_dbp', 's20_deret',
                             's20_d2'), (5, 6)),
                (DEVICE, ('s4_cmp', 's4_cnt', 's4_low', 's4_sw'), (7, 8)),
                ('the halt state persists', ('s9_wait',), (0,)),
                (READ, ('s5_rnd',), (9,)),
                (WRITTEN, ('s6_wi', 's6_wr', 's6_inv', 's6_iv', 's8_tlbr2', 's8_tlbr',
                           's8_tlbp'), (9, 10)),
                ('page-table accessed/dirty bits written', ('s7_lw', 's7_sw', 's7_dev'),
                 (10,)),
                (REGIME, ('s10_st', 's10_l', 's11_pb', 's11_l', 's11_pc', 's11_l2', 's11_pf',
                          's11_l3', 's11_ps', 's11_l4', 'c_ft', 'k_ft'), (10,)),
                (OWN, ('s14_pm',), (99,)),
                (ODD, ('s13_jr', 's13_j2'), (0,)),
            )),
            ('two processors', ['-DSMP2=1'], ['-smp', '2'], (
                ('an interrupt asserted during the session is lost', ('s15_sw',),
                 (11, 12, 13)),
            )),
        ),
        ('vec_refill', 'k_vec'), ('s2_lw', 's2_sw', 's2_ill', 's2_una'), {},
        says={FAULT: {'s2_l': 0xb0, 's2_l2': 0xb0},
              SLOT: {'s12_fl': 0xd1, 's12_tl': 0xd1},
              PERFORMED: {'s3_l': 0xe1, 's3_l0': 0xe0},
              REGIME: {'s10_l': 0xc1, 's11_l': 0xa1, 's11_l2': 0xa3, 's11_l3': 0xa3,
                       's11_l4': 0xa3, 'c_l': 0xe0, 'k_l': 0xe1}},
        behind={'c_sys': THERE, 'k_ert': THERE, 'k21_teq': At('k_vec')},
        past={SLOT: ('s12_fall', 's12_nfar', 's12_tfall'),
              PERFORMED: ('s16_far', 's20_never'), ODD: ('s13_odd',)},
        echo=(READ, WRITTEN, 'page-table accessed/dirty bits written')),
}


def flags(text):
    return set(name for name in text.replace('|', ',').split(',') if name)


class Blocks:
    """What names a block apart from its template's id, which a wrong path's blocks move:
    where it starts, its length, and its instructions."""

    def __init__(self):
        self.head = {}
        self.body = collections.defaultdict(hashlib.sha256)

    def row(self, row):
        if row[0] == 'template':
            self.head[row[1]] = tuple(row[2:])
        elif row[0] == 'insn':
            self.body[row[1]].update('\t'.join(row[2:]).encode())

    def name(self, tid):
        return '%s %s' % (' '.join(self.head.get(tid, ('?',))), self.body[tid].hexdigest())


# PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
# nothing on the correct path"
def correct_path(path):
    """The correct path of a decoded trace as one hash: every entry by its block, with the
    flag that only says its wrong path was empty left out; its own cells; the records between
    the entries; and the correct path's half of every block's profile, in no order of ids."""
    blocks, digest, attached, count = Blocks(), hashlib.sha256(), [], 0
    for row in rows(path):
        kind, line = row[0], None
        if kind in ('template', 'insn'):
            blocks.row(row)
        elif kind == 'entry':
            line = ['entry', blocks.name(row[2])] + row[3:7] + [
                ','.join(sorted(flags(row[7]) - {FIRST})), row[8]]
        elif kind == 'cell' and row[2] == '-1':
            line = ['cell'] + row[3:]
        elif kind in ('regfile', 'thread', 'space', 'end', 'leaf', 'mappings'):
            line = row
        elif kind == 'target':
            attached.append('\t'.join(['target', blocks.name(row[1])] + row[2:]))
        elif kind == 'tprofile' and row[2] != '0':
            attached.append('\t'.join(['tprofile', blocks.name(row[1]), row[2]]))
        elif kind == 'tprofile_target':
            attached.append('\t'.join(['tprofile_target', blocks.name(row[1])] + row[2:5]))
        if line is not None:
            count += kind == 'entry'
            digest.update('\t'.join(line).encode() + b'\n')
    for line in sorted(attached):
        digest.update(line.encode() + b'\n')
    return digest.hexdigest(), count


# PLAN 02 §6.4: "the budget never cuts a block, and a budget-ended excursion ends on a whole
# block with its branch resolved"
# PLAN 02a §5: "the session's host memory is bounded by the plugin's budget, not by a guard."
def chain_end(blocks, depth):
    """How one chain ended: 'budget', 'fetch', 'bound', or what is wrong with it.  A block is
    its executed instructions, whether it says the next fetch would fault, and whether its
    branch resolved.  The budget is asked where a branch resolves, so the block that spends
    it runs whole, where its terminator is within another budget's length; a wrong path that
    resolves none there is cut at twice the budget, the bound."""
    used = asked = 0
    for size, _, resolved in blocks[:-1]:
        used += size
        asked = used if resolved else asked
    size, faulted, resolved = blocks[-1]
    used += size
    if any(inner for _, inner, _ in blocks[:-1]):
        return 'a block inside the chain says its next fetch would fault'
    if asked >= depth:
        return 'a block begun with the budget spent'
    if used > 2 * depth:
        return 'ran past twice its budget'
    if faulted:
        return 'fetch'
    if not resolved:
        return 'bound' if used == 2 * depth else 'cut short of its bound with no fetch fault'
    return 'budget' if used >= depth else 'stopped short of its budget with no fetch fault'


# PLAN 02 §6.4: "Instructions fetched before a stop are always recorded, and the excursion
# records what stopped it: the budget, or that the fetch would fault."
def chains(path, depth):
    """{how a chain ended: how many}, the first chains that ended wrongly, and the PCs wrong
    paths executed."""
    ends, wrong, executed, chain = collections.Counter(), [], set(), None

    def close(chain):
        if chain is None:
            return
        seq, stated, first, blocks = chain
        if len(blocks) != stated:
            end = 'fewer blocks than it states'
        elif not blocks:
            end = 'empty: the first fetch would fault' if first else 'none chosen'
        else:
            end = chain_end(blocks, depth)
        ends[end] += 1
        if end not in ('budget', 'fetch', 'bound', 'none chosen',
                       'empty: the first fetch would fault'):
            wrong.append('entry %s: %s' % (seq, end))

    for row in rows(path):
        if row[0] == 'entry':
            close(chain)
            chain = (row[1], int(row[9]), FIRST in flags(row[7]), [])
        elif row[0] == 'wpblock':
            chain[3].append([int(row[5]) - int(row[4]), LAST in flags(row[6]), False])
        elif row[0] == 'cell' and row[2] != '-1':
            executed.add(int(row[4], 16))
            if row[5] == 'BRANCH_TAKEN':
                chain[3][int(row[2])][2] = True
    close(chain)
    return ends, wrong[:5], executed


# PLAN 03 §T5: "At every correct-path terminator seal, on the entry's template: `runs++`;
# `targets[outcome.target]++` (a not-taken branch went to its fall-through)."
def history(path):
    """The templates whose target list, counts or runs are not the outcomes of the
    correct-path entries that retired their terminator, in the order first seen; and how many
    templates have such entries."""
    stated, counted, runs = collections.defaultdict(list), {}, {}
    seen, ran, entry = collections.defaultdict(dict), collections.Counter(), {}
    for row in rows(path):
        if row[0] == 'target':
            stated[row[1]].append(int(row[3], 16))
        elif row[0] == 'tprofile':
            runs[row[1]] = int(row[2])
        elif row[0] == 'tprofile_target':
            counted[(row[1], int(row[2]))] = int(row[3])
        elif row[0] == 'entry':
            entry = {row[1]: row[2]}
        elif row[0] == 'cell' and row[2] == '-1' and row[5] == 'BRANCH_TARGET':
            tid = entry[row[1]]
            target = (int(row[4], 16) + int(row[7], 16)) & ((1 << 64) - 1)
            seen[tid][target] = seen[tid].get(target, 0) + 1
            ran[tid] += 1
    wrong = []
    for tid in sorted(set(seen) | set(stated), key=int):
        have = [(pc, counted.get((tid, k), 0)) for k, pc in enumerate(stated[tid])]
        if list(seen[tid].items()) != have or runs.get(tid, 0) != ran[tid]:
            wrong.append(tid)
    return wrong, len(seen)


def capped():
    resource.setrlimit(resource.RLIMIT_AS, (SESSION_SPACE, SESSION_SPACE))


# PLAN 02 §9.5: "Where the guest's execution is a function of its inputs (a single-vCPU
# user-mode run with the pins of 01 §3.9), the trace is bit-deterministic, wrong path included"
def emulated(cfg, command, base):
    """One run of the emulator, what it wrote in base.stdout and base.stderr: its exit
    status."""
    try:
        with open(base + '.stdout', 'wb') as out, open(base + '.stderr', 'wb') as err:
            return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                  env={}, timeout=cfg.timeout, preexec_fn=capped).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise build.Failure('%s: %s' % (command[0], problem))


def option(cfg, base, settings):
    """The tracer's option string for a trace into base.cst."""
    text = '%s,outfile=%s,%s' % (cfg.plugin, base, settings)
    if run.CODECS[cfg.compress][0]:
        text += ',compress=%s' % run.CODECS[cfg.compress][0]
    return text


def read_back(cfg, base):
    """base.cst decoded to base.tsv and audited; a trace no tool reads is a Failure."""
    if not os.path.exists(base + '.cst'):
        raise build.Failure('the run wrote no container %s.cst' % base)
    if run.decode(cfg, base + '.cst', base + '.tsv') != 0:
        raise build.Failure('cst_decode does not read %s.cst' % base)
    if run.audit(cfg, base + '.cst', base + '.audit') != 0:
        raise build.Failure('cst_audit does not account for %s.cst' % base)


def traced(cfg, elf, base, wrong_path, depth, cpu=()):
    """One traced run into base.cst, decoded to base.tsv; the emulator's exit status, or what
    kept the trace from being read.  The command lines of one program differ in no length."""
    settings = 'memdata=1,regdata=1,wp=%d,wpdepth=%d' % (wrong_path, depth)
    command = [cfg.qemu] + list(cpu) + ['-seed', str(cfg.seed), '-pid', str(PID), '-plugin',
                                        option(cfg, base, settings), elf]
    status = emulated(cfg, command, base)
    read_back(cfg, base)
    return status


def said(path, most=4096):
    with open(path, 'rb') as f:
        return f.read(most).decode(errors='replace')


# PLAN 04 §7: "WP cells: chain stops only by budget or fetch fault (counters for every former
# host stop read 0)"
def chain_cell(name, ends, wrong):
    """The cell of one trace's chains, from what chains() found of them."""
    told = ', '.join('%s=%d' % pair for pair in sorted(ends.items()))
    held = not wrong and ends['budget'] + ends['fetch'] + ends['bound'] > 0
    return ('%s: a chain ends by its budget or by a fetch that would fault' % name, held,
            '%s%s' % (told, '; ' + '; '.join(wrong) if wrong else ''))


# PLAN 02 §6.3: "Turning the wrong path on, or changing `wpdepth`, changes nothing on the
# correct path."
def seed_cells(cfg, out):
    """The seed's one-thread program: its chains, its history, and its correct path with no
    wrong path and with one at either budget."""
    base = os.path.join(out, '%s-%d-solo' % (cfg.isa.__name__.rsplit('.', 1)[-1], cfg.seed))
    with open(base + '.S', 'w') as f:
        f.write(program.assembly(program.generate(cfg.isa, cfg.seed, False)))
    build.link(cfg.isa, base + '.S', base + '.elf')
    runs = [(0, DEPTHS[0]), (1, DEPTHS[0]), (1, DEPTHS[1])]
    paths = []
    # A run that leaves no trace a tool reads has no correct path to compare: the cell fails.
    try:
        for k, (wrong_path, depth) in enumerate(runs):
            traced(cfg, base + '.elf', '%s.w%d' % (base, k), wrong_path, depth)
            paths.append('%s.w%d.tsv' % (base, k))
    except build.Failure as problem:
        return [('the wrong path on, and wpdepth, change nothing on the correct path', False,
                 str(problem))]
    hashes = [correct_path(path) for path in paths]
    cells = [chain_cell('wpdepth=%d' % depth, *chains(path, depth)[:2])
             for path, (_, depth) in zip(paths[1:], runs[1:])]
    for path, (wrong_path, depth) in zip(paths[1:], runs[1:]):
        wrong, judged = history(path)
        cells.append(('wpdepth=%d: a branch\'s history is its correct-path outcomes' % depth,
                      not wrong and judged > 0,
                      '%d templates judged, wrong: %s' % (judged, wrong[:5] or 'none')))
    same = len(set(hashes)) == 1 and hashes[0][1] > 0
    cells.append(('the wrong path on, and wpdepth, change nothing on the correct path', same,
                  '%d entries; wp=0 %s, wpdepth=%d %s, wpdepth=%d %s'
                  % (hashes[0][1], hashes[0][0][:16], DEPTHS[0], hashes[1][0][:16], DEPTHS[1],
                     hashes[2][0][:16])))
    return cells


# PLAN 04 §2.5: "(02a §5's list; each row is a function or gate above and a validator cell that
# drives a wrong path at exactly that leak and compares the machine with a `wp=0` run — the
# cell must fail with the gate removed)"
def gadget_cells(cfg, out, gadgets):
    """The gadget program under wrong paths.  A row holds where its gadget instructions ran on
    a wrong path and the correct path's check of what they left did not fail; the program
    leaves at its first failed check, so a row behind that one is not judged and fails too."""
    here = os.path.dirname(os.path.abspath(__file__))
    base = os.path.join(out, 'gadgets')
    done = build.tool([cfg.isa.TOOL + 'gcc', '-nostdlib', '-static'] + gadgets.cc +
                      [os.path.join(here, gadgets.source), '-o', base + '.elf'])
    if done.returncode != 0:
        raise build.Failure('the gadget program does not build: %s'
                            % done.stderr.decode(errors='replace')[-600:])
    # A run that leaves no trace to read, or one no tool reads, is a leak of every row.  The
    # program is run with no wrong path too, by a command line of the same length: what it
    # read of a source no check of its own can know (the entropy source) it says, and says
    # the same in both runs.
    try:
        plain = traced(cfg, base + '.elf', base + '.w0', 0, DEPTHS[0], gadgets.cpu)
        status = traced(cfg, base + '.elf', base + '.w1', 1, DEPTHS[0], gadgets.cpu)
    except build.Failure as problem:
        return [(leak, False, str(problem)) for leak, _, _ in gadgets.rows]
    base += '.w1'
    labels = build.symbols(cfg.isa, os.path.join(out, 'gadgets.elf'))
    ends, wrong, executed = chains(base + '.tsv', DEPTHS[0])
    refused = 'wrong-path session and refused' in said(base + '.stderr', 1 << 20)
    same = (plain, said(os.path.join(out, 'gadgets.w0.stdout'))) == (status,
                                                                    said(base + '.stdout'))
    also = {READ: '' if same else '; the program says another thing than with no wrong path'}
    for leak, beyond in gadgets.past.items():
        ran = [label for label in beyond if labels[label] in executed]
        also[leak] = (('; a wrong path ran on to %s' % ', '.join(ran) if ran else '') +
                      ('' if ends['bound'] or leak != UNBOUNDED else
                       '; no chain was cut at its bound'))
    loaded = watched(base + '.tsv', {labels[label]: label for label in gadgets.loads})[0]
    misread = {label: sorted(map(hex, loaded[label]))
               for label, value in gadgets.loads.items() if loaded[label] != {value}}
    also[ANSWERED] = ('; behind the call a wrong path loaded %s' % misread if misread else '')
    return [chain_cell('gadgets', ends, wrong)] + judged(
        gadgets.rows, labels, status, said(base + '.stdout'), executed, refused, also)


def judged(table, labels, status, printed, executed, refused=False, also=None, prefix=''):
    """The rows of one gadget run.  A row holds where every instruction that drives it ran on
    a wrong path, the run's checks of it did not fail, and the trace says nothing more of it
    (`also`: by leak, what it says)."""
    failed = int(printed.split('FAIL')[1].split()[0]) if 'FAIL' in printed else None
    passed = status == 0 and 'PASS' in printed and failed is None
    cells = []
    for leak, drive, numbers in table:
        missing = [label for label in drive if labels[label] not in executed]
        reached = passed or (failed is not None and failed > max(numbers))
        more = (also or {}).get(leak, '')
        held = not missing and reached and not refused and not more
        found = ('status %d, %s' % (status, 'PASS' if passed else 'FAIL %s' % failed) +
                 ('; no wrong path ran %s' % ', '.join(missing) if missing else '') +
                 ('; a system call reached the barrier' if refused else '') + more)
        cells.append((prefix + leak, held, found))
    return cells


# PLAN 04 §2.5: "WP load from an unmapped page; process continues; no handler block"
# PLAN 04 §2.5: "WP touches a new page; a later CP access to it misses the TLB"
def watched(path, at):
    """What the wrong paths of a decoded trace did at the watched PCs `at` {pc: label}: the
    data each watched load read, the sets of watched labels one chain ran, and the values each
    watched instruction left in a register."""
    loaded, together, chain = collections.defaultdict(set), set(), set()
    left = collections.defaultdict(set)
    for row in rows(path):
        if row[0] == 'entry':
            together.add(frozenset(chain))
            chain = set()
        elif row[0] == 'cell' and row[2] != '-1' and int(row[4], 16) in at:
            chain.add(at[int(row[4], 16)])
            if row[5] == 'LOAD_DATA':
                loaded[at[int(row[4], 16)]].add(int(row[7], 16))
            elif row[5] == 'DST_REG':
                left[at[int(row[4], 16)]].add(int(row[7], 16))
            elif row[5] == 'BRANCH_TARGET':
                left[at[int(row[4], 16)]].add(
                    (int(row[4], 16) + int(row[7], 16)) & ((1 << 64) - 1))
    together.add(frozenset(chain))
    return loaded, together, left


# PLAN 02 §6.2: "fetch did not know what it was until decode, so it fetched on sequentially"
# PLAN 02 §6.3: "Privilege and translation regime stay as they were at the terminator."
def behind(path, at):
    """Where the wrong path behind each correct-path terminator at the PCs `at` {pc: label}
    began, by label: THERE, the address it began at, or why its entry has none."""
    began, head, entry = collections.defaultdict(set), {}, None

    def close(entry):
        if entry is None or entry[2] is None:
            return
        tid, faulted, label, block = entry
        if block is not None:
            there = head[block][0] == head[tid][2]
            began[label].add(THERE if there else int(head[block][0], 16))
        else:
            began[label].add(FAULTED if faulted else UNJUDGED)

    for row in rows(path):
        if row[0] == 'template':
            head[row[1]] = tuple(row[2:])
        elif row[0] == 'entry':
            close(entry)
            entry = [row[2], FIRST in flags(row[7]), None, None]
        elif row[0] == 'wpblock' and row[2] == '0':
            entry[3] = row[3]
        elif (row[0] == 'cell' and row[2] == '-1' and row[5] == 'BRANCH_TAKEN'
              and int(row[4], 16) in at):
            entry[2] = at[int(row[4], 16)]
    close(entry)
    return began


# PLAN 02 §6.2: "the target this branch PC has gone to most often on the correct path other than
# *t*; a tie goes to the earliest observed"
def elsewhere(went, target, through):
    """Where the wrong path of an indirect branch that went to `target` begins: `went` is where
    its PC has gone on the correct path, in the order first seen, with how often."""
    others = [(there, often) for there, often in went.items() if there != target]
    return max(others, key=lambda other: other[1])[0] if others else through


# The kinds of branch behind which a wrong path begins at the fall-through whichever way the
# branch went: one with no condition that is direct, of syscall kind, or an exception return.
# PLAN 02 §6.2: "syscall-type or exception-return instruction, either mode"
SEQUENTIAL = ('BRANCH_DIRECT', 'BRANCH_SYSCALL', 'BRANCH_ERET')


# PLAN 02 §6.2: "| conditional, taken | it predicted not taken | the fall-through |"
# PLAN 02 §6.2: "The history is the segment's own, correct-path only, per branch PC, exact"
def astray(path, ordered):
    """The wrong paths behind the branches a trace's correct path took: how many are judged, and
    those that do not begin where they are to.  Behind a direct branch that is its fall-through;
    behind an indirect one it is chosen from where the branch's PC went before in this trace,
    judged where the trace is `ordered` as its threads ran (one processor).  The trace is
    judged by its own templates and its own history, so each segment of a run is judged apart."""
    head, ends, went, entry, found, wrong = {}, {}, collections.defaultdict(dict), None, 0, []

    def close(tid, at, taken, target, block):
        kind = ends.get(tid)
        if at is not None and target is not None:
            went[at][target] = went[at].get(target, 0) + 1
        through = kind in SEQUENTIAL or (kind == 'BRANCH_DIRECT?' and taken)
        chosen = ordered and kind == 'BRANCH_INDIRECT' and target is not None
        if block is None or not (through or chosen):
            return 0
        after = int(head[tid][2], 16)
        want = after if through else elsewhere(went[at], target, after)
        if int(head[block][0], 16) != want:
            wrong.append('%s behind the block at %s, to begin at %#x'
                         % (head[block][0], head[tid][0], want))
        return 1

    for row in rows(path):
        if row[0] == 'template':
            head[row[1]] = tuple(row[2:])
        elif row[0] == 'insn' and row[5] != 'BRANCH_NONE':
            # a block's one branch: its last instruction, or the one ahead of its delay slot
            ends[row[1]] = row[5] + ('?' if 'CST_INSN_FLAG_BRANCH_COND' in row[7] else '')
        elif row[0] == 'entry':
            found += close(*entry) if entry else 0
            entry = [row[2], None, False, None, None]
        elif row[0] == 'wpblock' and row[2] == '0':
            entry[4] = row[3]
        elif row[0] == 'cell' and row[2] == '-1' and row[5] == 'BRANCH_TAKEN':
            entry[1], entry[2] = int(row[4], 16), row[7] == '0x1'
        elif row[0] == 'cell' and row[2] == '-1' and row[5] == 'BRANCH_TARGET':
            entry[3] = (int(row[4], 16) + int(row[7], 16)) & ((1 << 64) - 1)
    found += close(*entry) if entry else 0
    return found, wrong


# PLAN 02 §6.3: "A branch inside the wrong path follows its own evaluated direction; there are no
# nested wrong paths."
def unlinked(path):
    """The blocks of a trace's wrong paths that stand behind a block whose branch resolved: how
    many there are, and those that do not begin where that branch went.  Where a block's branch
    went is among the block's own cells, which no numbering of templates moves, so a wrong path
    whose blocks are named by another segment's numbers does not hold together here."""
    head, ahead, found, wrong = {}, None, 0, []
    for row in rows(path):
        if row[0] == 'template':
            head[row[1]] = tuple(row[2:])
        elif row[0] == 'entry':
            ahead = None
        elif row[0] == 'wpblock':
            tid, taken, went = ahead or (None, None, None)
            went = int(head[tid][2], 16) if taken is False and went is None else went
            if went is not None:
                found += 1
                if int(head[row[3]][0], 16) != went:
                    wrong.append('entry %s: block %s begins at %s, behind a branch that went '
                                 'to %#x' % (row[1], row[2], head[row[3]][0], went))
            ahead = [row[3], None, None]
        elif row[0] == 'cell' and row[2] != '-1' and row[5] == 'BRANCH_TAKEN':
            ahead[1] = row[7] == '0x1'
        elif row[0] == 'cell' and row[2] != '-1' and row[5] == 'BRANCH_TARGET':
            ahead[2] = (int(row[4], 16) + int(row[7], 16)) & ((1 << 64) - 1)
    return found, wrong


TIE = "a tie between a branch's other targets goes to the one its PC went to first"


# PLAN 03 §T2: "It is per branch instruction, so where several templates end at one terminator
# (overlapping blocks) the history is the sum over `by_terminator[pc]`."
def tied(isa):
    """A program whose one indirect jump ends two blocks, the one entered at `second` run first.
    The jump goes to `zero` from `second`, to `one` from `first`, to `two` from `second` and to
    `zero` again from `first`: there its other two targets have one visit each, and `one` is
    the earlier, which the block that was made later saw."""
    t = Text(isa)
    t.at('_start', '__start')
    t.put(isa.small(isa.COUNTER, 2))
    t.put(isa.address(isa.POINTER, 'zero'))
    t.end(isa.jump('second'))
    t.at('first')
    t.small()
    t.at('second')
    t.end(isa.jump_reg(isa.POINTER))
    t.at('zero')
    t.end(isa.count_down(isa.COUNTER, 'again'))
    t.lines.append('    ' + window_program.EXIT[isa.NAME] % 0)
    for label, target, entry in (('again', 'one', 'first'), ('one', 'two', 'second'),
                                 ('two', 'zero', 'first')):
        t.at(label)
        t.put(isa.address(isa.POINTER, target))
        t.end(isa.jump(entry))
    return '\n'.join(t.lines) + '\n'


# PLAN 02 §6.2: "the target this branch PC has gone to most often on the correct path other than
# *t*; a tie goes to the earliest observed"
def tie_cells(cfg, out):
    """The program of tied() under a wrong path: where the one behind each of its jumps begins."""
    base = os.path.join(out, 'tie')
    try:
        window_program.link(cfg.isa, tied(cfg.isa), base + '.elf')
        status = traced(cfg, base + '.elf', base, 1, DEPTHS[0])
    except build.Failure as problem:
        return [(TIE, False, str(problem))]
    found, wrong = astray(base + '.tsv', True)
    return [(TIE, status == 0 and found >= 3 and not wrong,
             'exit %d; %d wrong paths judged; begun elsewhere: %s'
             % (status, found, wrong[:3] or 'none'))]


def machine_judged(cfg, machine, name, table, status, base):
    """The rows of one traced boot of the gadget machine, and its chains."""
    labels = build.symbols(cfg.isa, base + '.elf')
    ends, wrong, executed = chains(base + '.tsv', DEPTHS[0])
    names = machine.vectors + machine.faults + tuple(machine.loads) + tuple(
        label for by in machine.says.values() for label in by)
    loaded, together, left = watched(base + '.tsv', {labels[label]: label for label in names})
    entered = [sorted(chain) for chain in together
               if chain & set(machine.faults) and chain & set(machine.vectors)]
    misread = {label: sorted(map(hex, loaded[label]))
               for label, value in machine.loads.items() if loaded[label] != {value}}
    also = {FAULT: '; a wrong path that faulted went on in a handler: %s' % entered[:2]
            if entered else '',
            SURVIVES: '; a wrong path read by another table than the one there is: %s'
            % misread if misread else ''}
    # PLAN 02 §6.3: "Privilege and translation regime stay as they were at the terminator."
    # A datum named by a symbol is its address, and what the instruction left in its register.
    for leak, by in machine.says.items():
        found = {label: (left[label], labels[value]) if isinstance(value, str)
                 else (loaded[label], value) for label, value in by.items()}
        other = {label: sorted(map(hex, have))
                 for label, (have, value) in found.items() if have != {value}}
        if other:
            also[leak] = also.get(leak, '') + (
                '; a wrong path read what the leak leaves it: %s' % other)
    began = behind(base + '.tsv', {labels[label]: label for label in machine.behind})
    # PLAN 02 §6.2: "fired: the fall-through; not fired: the handler from kernel code, none from
    # user code"
    elsewhere = {label: sorted(hex(b) if isinstance(b, int) else b for b in began[label])
                 for label, where in machine.behind.items()
                 if began[label] != {labels[where.label] if isinstance(where, At) else where}}
    if elsewhere:
        also[REGIME] = also.get(REGIME, '') + (
            '; the wrong path behind a transfer began: %s' % elsewhere)
    # PLAN 02 §6.3: "After the excursion every architectural register, every byte of memory,
    # every device, interrupt line, timer, TLB entry, monitor and counter is what it would be
    # had it not run"
    for leak, beyond in machine.past.items():
        ran = [label for label in beyond if labels[label] in executed]
        if ran:
            also[leak] = also.get(leak, '') + '; a wrong path ran on to %s' % ', '.join(ran)
    if said(base + '.stdout').strip() != said(base + '.bare.stdout').strip():
        for leak in machine.echo:
            also[leak] = also.get(leak, '') + '; the machine says another thing than untraced'
    prefix = 'system, %s: ' % name
    return [chain_cell('system, %s' % name, ends, wrong)] + judged(
        table, labels, status, said(base + '.stdout'), executed, also=also, prefix=prefix)


# PLAN 04 §2.5: "(02a §5's list; each row is a function or gate above and a validator cell that
# drives a wrong path at exactly that leak and compares the machine with a `wp=0` run — the
# cell must fail with the gate removed)"
def machine_cells(cfg, emulator, out, machine, guest, place):
    """One guest of the gadget machine: booted untraced, where it must say that it ran as
    written, and traced with wrong paths, where its rows are judged."""
    name, macros, board, table, *asked = guest
    here = os.path.dirname(os.path.abspath(__file__))
    base = os.path.join(out, 'machine%d' % place)
    done = build.tool([cfg.isa.TOOL + 'gcc', '-nostdlib', '-static', '-Wl,--no-relax',
                       '-Wl,--build-id=none', '-Wl,--no-warn-rwx-segments', '-Wa,-I' + out,
                       '-T', os.path.join(here, machine.script)] + machine.cc + macros +
                      [os.path.join(here, machine.source), '-o', base + '.elf'])
    if done.returncode != 0:
        raise build.Failure('the gadget machine does not build: %s'
                            % done.stderr.decode(errors='replace')[-600:])
    command = [emulator] + machine.board + board + ['-nographic', '-kernel', base + '.elf']
    status = emulated(cfg, command, base + '.bare')
    printed = said(base + '.bare.stdout').strip()
    cells = [('system, %s: the machine as written, untraced' % name,
              status == 0 and printed.endswith('PASS'), 'status %d, "%s"'
              % (status, printed[-40:]))]
    settings = ','.join(['trace_window=marker,memdata=1,regdata=1,wp=1,wpdepth=%d'
                         % DEPTHS[0]] + asked)
    try:
        status = emulated(cfg, command + ['-plugin', option(cfg, base, settings)], base)
        read_back(cfg, base)
    except build.Failure as problem:
        return cells + [('system, %s: %s' % (name, leak), False, str(problem))
                        for leak, _, _ in table]
    cells += machine_judged(cfg, machine, name, table, status, base)
    if '-icount' in board:
        cells.append(counted_cell(cfg, command, name, base))
    return cells


# PLAN 02 §7.4: "While the tracer is loaded a user-mode guest's time reads come from one
# deterministic time base per process, shared by its threads as a real machine's synchronized
# counter is, so the trace does not depend on the host oscillator"
# PLAN 02a §5: "**Time does not move in the session** (02 §7): the guest-visible clocks and
# counters stand still"
# PLAN 01 §3.9: "With the byte-stability breakers pinned (ASLR, kernel randomness, process
# identity, host scheduling, inherited environment)"
def timed_cells(cfg, out, gadgets):
    """The time-base program, traced with no wrong path and twice with one.  Its readings are
    the host's where the two wrong-path traces are other bytes; a wrong path's reading moved
    the counter where the correct path with it is another than the correct path without; and
    the program itself leaves with 1 where a reading did not follow the one before it.  The
    runs keep to one host processor: x86-64's RDTSCP also reads which processor it is on."""
    here = os.path.dirname(os.path.abspath(__file__))
    base = os.path.join(out, 'time')
    done = build.tool([cfg.isa.TOOL + 'gcc', '-nostdlib', '-static'] + gadgets.cc +
                      [os.path.join(here, 'wrongpath_time.S'), '-o', base + '.elf'])
    if done.returncode != 0:
        raise build.Failure('the time-base program does not build: %s'
                            % done.stderr.decode(errors='replace')[-600:])
    titles = ('time: a counter\'s readings follow one another',
              'time: the readings are the same in every run',
              'time: a wrong path\'s reading moves no counter')
    runs = (('w0', 0), ('w1', 1), ('w2', 1))
    allowed = os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0, {min(allowed)})
        status = [traced(cfg, base + '.elf', '%s.%s' % (base, name), wrong_path, DEPTHS[0],
                         gadgets.cpu) for name, wrong_path in runs]
        first, second = (run.members(cfg, '%s.%s.cst' % (base, name)) for name in ('w1', 'w2'))
    except (build.Failure, run.Failure) as problem:
        return [(title, False, str(problem)) for title in titles]
    finally:
        os.sched_setaffinity(0, allowed)
    differ = [name for name in ('body', 'templates', 'mappings')
              if not first.get(name, (0,))[0] or first.get(name) != second.get(name)]
    at = build.symbols(cfg.isa, base + '.elf')['t_wp']
    ran = at in chains(base + '.w1.tsv', DEPTHS[0])[2]
    off, on = correct_path(base + '.w0.tsv'), correct_path(base + '.w1.tsv')
    return [(titles[0], status == [0, 0, 0], 'the three runs left with %s' % status),
            (titles[1], not differ, 'members of other bytes in two runs: %s'
             % (', '.join(differ) or 'none')),
            (titles[2], ran and off == on and off[1] > 0,
             '%d entries; wp=0 %s, wp=1 %s%s' % (off[1], off[0][:16], on[0][:16], '' if ran else
                                                '; no wrong path made the reading'))]


# PLAN 02 §6.3: "Turning the wrong path on, or changing `wpdepth`, changes nothing on the
# correct path."
# PLAN 02a §5: "**Time does not move in the session** (02 §7): the guest-visible clocks and
# counters stand still"
def counted_cell(cfg, command, name, base):
    """Under instruction-count time a machine's execution is a function of its inputs, its
    timer's interrupts among them: the boot traced with no wrong path has the correct path of
    the boot at `base`, traced with one."""
    title = 'system, %s: the wrong path on changes nothing on the correct path' % name
    settings = 'trace_window=marker,memdata=1,regdata=1,wp=0,wpdepth=%d' % DEPTHS[0]
    try:
        emulated(cfg, command + ['-plugin', option(cfg, base + '.w0', settings)], base + '.w0')
        read_back(cfg, base + '.w0')
    except build.Failure as problem:
        return (title, False, str(problem))
    off, on = correct_path(base + '.w0.tsv'), correct_path(base + '.tsv')
    return (title, off == on and off[1] > 0,
            '%d entries; wp=0 %s, wp=1 %s' % (off[1], off[0][:16], on[0][:16]))


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.wrongpath')
    parser.add_argument('--isa', required=True, choices=sorted(GADGETS))
    parser.add_argument('--seed', required=True, type=lambda text: int(text, 0))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=900, help='seconds a run may take')
    args = parser.parse_args()
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    isa = __import__(__package__ + '.' + args.isa, fromlist=['isa'])
    cfg = run.Config(isa, args.seed, os.path.join(args.build_dir, 'qemu-' + args.isa),
                     os.path.join(plugins, 'libchampsim_tracer.so'),
                     os.path.join(plugins, 'cst_decode'), os.path.join(plugins, 'cst_audit'),
                     args.compress, args.timeout)
    try:
        os.makedirs(args.out, exist_ok=True)
        cells = seed_cells(cfg, args.out) + tie_cells(cfg, args.out)
        cells += gadget_cells(cfg, args.out, GADGETS[args.isa])
        # PLAN 02a §6: "In user mode, a guest cycle or time read returns one deterministic
        # time base per process, shared by its threads (02 §7.4)."
        cells += timed_cells(cfg, args.out, GADGETS[args.isa])
        machine = MACHINES[args.isa]
        markers(args.isa, args.out)
        for place, guest in enumerate(machine.guests):
            cells += machine_cells(cfg, os.path.join(args.build_dir, machine.qemu), args.out,
                                   machine, guest, place)
    except (build.Failure, run.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[wrongpath] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in cells:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in cells)
    print('[wrongpath] %s seed %d: %d held, %d failed'
          % (args.isa, args.seed, len(cells) - failed, failed))
    return 1 if failed or not cells else 0


if __name__ == '__main__':
    sys.exit(main())
