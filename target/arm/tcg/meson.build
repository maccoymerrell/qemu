# PLAN 04 §2.1: "Each target carries one table `target/<isa>/insn-facts-words.tsv` (new): one row
# per decode site, naming the generic word that site states."
# The three decoders of an A64 instruction state their sites' words, operands and vector
# geometry from the tables; the scope is the three decode files, since a row of the tables may
# be a site of any of them.  sme-fa64.decode decodes no instruction: it tells the translator
# which encodings a streaming mode without FEAT_SME_FA64 traps, ahead of the decode, and states
# nothing.
# FIXME extra_args should accept files()
a64_facts_dir = meson.current_source_dir()
a64_facts_args = [
  '--insn-facts-words=' + a64_facts_dir / '../insn-facts-words.tsv',
  '--insn-facts-implicit=' + a64_facts_dir / '../insn-facts-implicit.tsv',
  '--insn-facts-lanes=' + a64_facts_dir / '../insn-facts-lanes.tsv',
]
foreach d : ['a64.decode', 'sve.decode', 'sme.decode']
  a64_facts_args += '--insn-facts-scope=' + a64_facts_dir / d
endforeach
# PLAN 04 §2.1: "The table is the source of the `insn_facts_word` strings and of T1's build gate
# (§3.2)."
# The tables and the scope are inputs of every decoder, so a change to either regenerates them.
a64_facts_inputs = files('../insn-facts-words.tsv', '../insn-facts-implicit.tsv',
                         '../insn-facts-lanes.tsv', 'a64.decode', 'sve.decode', 'sme.decode',
                         '../../../scripts/decodetree.py')
gen_a64 = [
  decodetree.process('sme-fa64.decode', extra_args: '--static-decode=disas_sme_fa64'),
]
foreach d : [['a64', ['--static-decode=disas_a64']],
             ['sve', ['--decode=disas_sve']],
             ['sme', ['--decode=disas_sme']]]
  gen_a64 += custom_target('decode-' + d[0] + '.c.inc',
                           input: d[0] + '.decode',
                           output: 'decode-' + d[0] + '.c.inc',
                           depend_files: a64_facts_inputs,
                           command: [find_program('../../../scripts/decodetree.py'), '@INPUT@']
                                    + d[1] + a64_facts_args + ['-o', '@OUTPUT@'])
endforeach

gen_a32 = [
  decodetree.process('neon-shared.decode', extra_args: '--decode=disas_neon_shared'),
  decodetree.process('neon-dp.decode', extra_args: '--decode=disas_neon_dp'),
  decodetree.process('neon-ls.decode', extra_args: '--decode=disas_neon_ls'),
  decodetree.process('vfp.decode', extra_args: '--decode=disas_vfp'),
  decodetree.process('vfp-uncond.decode', extra_args: '--decode=disas_vfp_uncond'),
  decodetree.process('m-nocp.decode', extra_args: '--decode=disas_m_nocp'),
  decodetree.process('mve.decode', extra_args: '--decode=disas_mve'),
  decodetree.process('a32.decode', extra_args: '--static-decode=disas_a32'),
  decodetree.process('a32-uncond.decode', extra_args: '--static-decode=disas_a32_uncond'),
  decodetree.process('t32.decode', extra_args: '--static-decode=disas_t32'),
  decodetree.process('t16.decode', extra_args: ['-w', '16', '--static-decode=disas_t16']),
]

arm_ss.add(gen_a32)
arm_ss.add(when: 'TARGET_AARCH64', if_true: gen_a64)

arm_ss.add(files(
  'cpu32.c',
  'gengvec.c',
  'translate.c',
  'translate-m-nocp.c',
  'translate-mve.c',
  'translate-neon.c',
  'translate-vfp.c',
  'crypto_helper.c',
  'hflags.c',
  'iwmmxt_helper.c',
  'm_helper.c',
  'mve_helper.c',
  'neon_helper.c',
  'op_helper.c',
  'tlb_helper.c',
  'vec_helper.c',
  'tlb-insns.c',
  'arith_helper.c',
  'vfp_helper.c',
))

arm_ss.add(when: 'TARGET_AARCH64', if_true: files(
  'cpu64.c',
  'gengvec64.c',
  'translate-a64.c',
  'translate-sve.c',
  'translate-sme.c',
  'helper-a64.c',
  'mte_helper.c',
  'pauth_helper.c',
  'sme_helper.c',
  'sve_helper.c',
))

arm_system_ss.add(files(
  'psci.c',
))

arm_system_ss.add(when: 'CONFIG_ARM_V7M', if_true: files('cpu-v7m.c'))
arm_user_ss.add(when: 'TARGET_AARCH64', if_false: files('cpu-v7m.c'))
