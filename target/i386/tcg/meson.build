i386_ss.add(when: 'CONFIG_TCG', if_true: files(
  'access.c',
  'bpt_helper.c',
  'cc_helper.c',
  'excp_helper.c',
  'fpu_helper.c',
  'int_helper.c',
  'mem_helper.c',
  'misc_helper.c',
  'mpx_helper.c',
  'seg_helper.c',
  'tcg-cpu.c',
  'translate.c'), if_false: files('tcg-stub.c'))

# PLAN 04 §2.1: "the rows a site needs live in two tables per target"
# The x86 statements: translate.c includes the fragment generated from the two tables of
# target/i386 and from the lines where the decode table's rows and the arms of the legacy
# opcode switches stand.
x86_facts_tools = meson.project_source_root() / 'contrib/plugins/champsim_tracer/tools'
i386_ss.add(when: 'CONFIG_TCG', if_true: custom_target('insn-facts-x86.c.inc',
  output: 'insn-facts-x86.c.inc',
  command: [python, x86_facts_tools / 'x86_facts_gen.py',
            '--source-root', meson.project_source_root(), '-o', '@OUTPUT@'],
  depend_files: files('../insn-facts-words.tsv', '../insn-facts-implicit.tsv',
                      'decode-new.c.inc', 'translate.c',
                      '../../../contrib/plugins/champsim_tracer/tools/x86_facts_gen.py',
                      '../../../contrib/plugins/champsim_tracer/tools/sites_check.py')))

subdir('system')
subdir('user')
