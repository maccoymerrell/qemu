#
# ChampSim Tracer validator
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The seed-driven self-check of the tracer.  A program is generated from a seed and run twice:
# on a model of the machine, which says what every instruction of it does, and under the
# tracer; the cells hold the trace to the model.  Run it from this directory's parent:
#
#   python -m champsim_tracer_validator all --isa riscv64 --seed 4242 \
#          --build-dir <build> -o <out>
#
# PLAN 01 §3.11: "the seed-driven multi-ISA validator that is the primary regression suite"
#
# machine.py   the model machine: registers, memory, threads, the steps a thread retires
# riscv64.py   an ISA: its instructions as assembly text with what each does on the model
# program.py   the seeded program, region by region, and its model run
# signals.py   the signals a program takes: its handlers, and what raises each
# build.py     linking a program; its symbols and its loadable image
# run.py       tracing under the build's qemu; cst_decode, cst_audit, a container's members
# trace.py     a decoded trace as per-thread instruction streams
# cells.py     the cells: one property of the trace each, held to the model
# __main__.py  the command line
