# PLAN 04 §2.1: "Each target carries one table `target/<isa>/insn-facts-words.tsv` (new): one row
# per decode site, naming the generic word that site states."
# Every decoder states its sites' words and implicit operands from the two tables; the scope is
# every decode file of the target, since one site may be reached from several of them.
# FIXME extra_args should accept files()
insn_facts_dir = meson.current_source_dir()
insn_facts_args = [
  '--insn-facts-words=' + insn_facts_dir / 'insn-facts-words.tsv',
  '--insn-facts-implicit=' + insn_facts_dir / 'insn-facts-implicit.tsv',
]
foreach d : ['insn16.decode', 'insn32.decode', 'xthead.decode', 'XVentanaCondOps.decode']
  insn_facts_args += '--insn-facts-scope=' + insn_facts_dir / d
endforeach
# PLAN 04 §2.1: "The table is the source of the `insn_facts_word` strings and of T1's build gate
# (§3.2)."
# The tables and the scope are inputs of every decoder, so a change to either regenerates them.
insn_facts_inputs = files('insn-facts-words.tsv', 'insn-facts-implicit.tsv', 'insn16.decode',
                          'insn32.decode', 'xthead.decode', 'XVentanaCondOps.decode',
                          '../../scripts/decodetree.py')
gen = []
foreach d : [['insn16', ['--static-decode=decode_insn16', '--insnwidth=16']],
             ['insn32', ['--static-decode=decode_insn32']],
             ['xthead', ['--static-decode=decode_xthead']],
             ['XVentanaCondOps', ['--static-decode=decode_XVentanaCodeOps']]]
  gen += custom_target('decode-' + d[0] + '.c.inc',
                       input: d[0] + '.decode',
                       output: 'decode-' + d[0] + '.c.inc',
                       depend_files: insn_facts_inputs,
                       command: [find_program('../../scripts/decodetree.py'), '@INPUT@']
                                + d[1] + insn_facts_args + ['-o', '@OUTPUT@'])
endforeach

riscv_ss = ss.source_set()
riscv_ss.add(gen)
riscv_ss.add(files(
  'cpu.c',
  'cpu_helper.c',
  'csr.c',
  'fpu_helper.c',
  'gdbstub.c',
  'op_helper.c',
  'vector_helper.c',
  'vector_internals.c',
  'bitmanip_helper.c',
  'translate.c',
  'm128_helper.c',
  'crypto_helper.c',
  'zce_helper.c',
  'vcrypto_helper.c'
))

riscv_system_ss = ss.source_set()
riscv_system_ss.add(files(
  'arch_dump.c',
  'pmp.c',
  'debug.c',
  'monitor.c',
  'machine.c',
  'pmu.c',
  'th_csr.c',
  'time_helper.c',
  'riscv-qmp-cmds.c',
))

subdir('tcg')
subdir('kvm')

target_arch += {'riscv': riscv_ss}
target_system_arch += {'riscv': riscv_system_ss}
