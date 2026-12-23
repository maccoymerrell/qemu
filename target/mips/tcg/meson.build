# PLAN 04 §2.1: "Each target carries one table `target/<isa>/insn-facts-words.tsv` (new): one row
# per decode site, naming the generic word that site states."
# The decoders the 32-bit little-endian build reaches state their sites' words, operands and
# vector geometry from the tables; the scope is their three decode files, since a row of the
# tables may be a site of any of them, and a row of an arm of an opcode switch is no
# decoder's.  The decoders of the 64-bit build alone state nothing.
# FIXME extra_args should accept files()
mips_facts_dir = meson.current_source_dir()
mips_facts_args = [
  '--insn-facts-words=' + mips_facts_dir / '../insn-facts-words.tsv',
  '--insn-facts-implicit=' + mips_facts_dir / '../insn-facts-implicit.tsv',
  '--insn-facts-lanes=' + mips_facts_dir / '../insn-facts-lanes.tsv',
]
foreach d : ['rel6.decode', 'msa.decode', 'vr54xx.decode']
  mips_facts_args += '--insn-facts-scope=' + mips_facts_dir / d
endforeach
# PLAN 04 §2.1: "The table is the source of the `insn_facts_word` strings and of T1's build gate
# (§3.2)."
# The tables and the scope are inputs of every decoder, so a change to either regenerates them.
mips_facts_tables = files('../insn-facts-words.tsv', '../insn-facts-implicit.tsv',
                          '../insn-facts-lanes.tsv')
mips_facts_inputs = mips_facts_tables + files('rel6.decode', 'msa.decode', 'vr54xx.decode',
                                              '../../../scripts/decodetree.py')
gen = [
  decodetree.process('tx79.decode', extra_args: '--static-decode=decode_tx79'),
  decodetree.process('octeon.decode', extra_args: '--decode=decode_ext_octeon'),
  decodetree.process('lcsr.decode', extra_args: '--decode=decode_ase_lcsr'),
  decodetree.process('godson2.decode', extra_args: ['--static-decode=decode_godson2']),
  decodetree.process('loong-ext.decode', extra_args: ['--static-decode=decode_loong_ext']),
]
foreach d : [['rel6', '--decode=decode_isa_rel6'],
             ['msa', '--decode=decode_ase_msa'],
             ['vr54xx', '--decode=decode_ext_vr54xx']]
  gen += custom_target('decode-' + d[0] + '.c.inc',
                       input: d[0] + '.decode',
                       output: 'decode-' + d[0] + '.c.inc',
                       depend_files: mips_facts_inputs,
                       command: [find_program('../../../scripts/decodetree.py'), '@INPUT@',
                                 d[1]] + mips_facts_args + ['-o', '@OUTPUT@'])
endforeach
# PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the companion `*_translate.c*` files"
# The statements of the arms: translate.c and mxu_translate.c include the fragment generated
# from the same tables and from the lines where the arms' statements stand.
mips_facts_tools = meson.project_source_root() / 'contrib/plugins/champsim_tracer/tools'
gen += custom_target('insn-facts-mips.c.inc',
  output: 'insn-facts-mips.c.inc',
  command: [python, mips_facts_tools / 'mips_facts_gen.py',
            '--source-root', meson.project_source_root(), '-o', '@OUTPUT@'],
  depend_files: mips_facts_tables + [
    'meson.build', 'translate.c', 'mxu_translate.c', 'micromips_translate.c.inc',
    'mips16e_translate.c.inc', 'nanomips_translate.c.inc',
    '../../../contrib/plugins/champsim_tracer/tools/mips_facts_gen.py',
    '../../../contrib/plugins/champsim_tracer/tools/sites_check.py'])

mips_ss.add(gen)
mips_ss.add(files(
  'dsp_helper.c',
  'exception.c',
  'fpu_helper.c',
  'ldst_helper.c',
  'lmmi_helper.c',
  'msa_helper.c',
  'msa_translate.c',
  'op_helper.c',
  'rel6_translate.c',
  'translate.c',
  'translate_addr_const.c',
  'txx9_translate.c',
  'vr54xx_helper.c',
  'vr54xx_translate.c',
))
mips_ss.add(when: 'TARGET_MIPS64', if_true: files(
  'tx79_translate.c',
  'octeon_translate.c',
  'lcsr_translate.c',
  'loong_translate.c',
), if_false: files(
  'mxu_translate.c',
))

if have_system
  subdir('system')
endif
