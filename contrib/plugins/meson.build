contrib_plugins = ['bbv', 'cache', 'cflow', 'drcov', 'execlog', 'hotblocks',
                   'hotpages', 'howvec', 'hwprofile', 'ips', 'stoptrigger']
if host_os != 'windows'
  # lockstep uses socket.h
  contrib_plugins += 'lockstep'
endif

t = []
if get_option('plugins')
  foreach i : contrib_plugins
    if host_os == 'windows'
      t += shared_module(i, files(i + '.c') + 'win32_linker.c',
                        include_directories: '../../include/qemu',
                        link_depends: [win32_qemu_plugin_api_lib],
                        link_args: win32_qemu_plugin_api_link_flags,
                        dependencies: glib)
    else
      t += shared_module(i, files(i + '.c'),
                        include_directories: '../../include/qemu',
                        dependencies: glib)
    endif
  endforeach
endif

# ChampSim Tracer: one C++17 module, built from its entry file and the files
# of the parts that have landed.  QEMU's own headers come after the system's
# (-idirafter): include/qemu/ctype.h would otherwise shadow <ctype.h> for the
# C++ standard library.
# PLAN 04 §1.2: "`contrib/plugins/meson.build` | build | the plugin's sources
# and the tools"
# PLAN 04 §0.4: "C++17, one translation unit per part, no C TUs beyond QEMU's
# own"
#
# The two gates, champsim_tracer/tools/vocab_check.py and sites_check.py,
# become build steps here in the commit that lands the first per-target
# tables and the vocabulary: each fails when it has nothing to check.
# PLAN 04 §3.2: "the script also fails when a words file is missing"
if get_option('plugins') and host_os != 'windows'
  add_languages('cpp', native: false)
  qemu_headers = meson.project_source_root() / 'include' / 'qemu'
  # The gates, for the targets whose tables have landed: riscv64, x86_64, aarch64 and
  # mipsel.
  # PLAN 04 §3.2: "a word with no row **fails the build**: the build step runs
  # `tools/vocab_check.py` (new), which diffs every target's `insn-facts-words.tsv` against
  # the table and exits non-zero on a missing row"
  # PLAN 04 §2.1: "enumerates the sites per target as the table says and fails the build when a
  # site has no row in either table, or a row names a site that does not exist"
  cst_gates = meson.current_source_dir() / 'champsim_tracer' / 'tools'
  cst_vocab = files('champsim_tracer/champsim_tracer_vocab.cc')
  cst_tables = files('../../target/riscv/insn-facts-words.tsv',
                     '../../target/riscv/insn-facts-implicit.tsv',
                     '../../target/riscv/csr.c',
                     '../../target/riscv/meson.build')
  cst_x86_tables = files('../../target/i386/insn-facts-words.tsv',
                         '../../target/i386/insn-facts-implicit.tsv',
                         '../../target/i386/tcg/decode-new.c.inc',
                         '../../target/i386/tcg/translate.c')
  cst_a64_tables = files('../../target/arm/insn-facts-words.tsv',
                         '../../target/arm/insn-facts-implicit.tsv',
                         '../../target/arm/tcg/a64.decode',
                         '../../target/arm/tcg/sve.decode',
                         '../../target/arm/tcg/sme.decode')
  cst_mips_tables = files('../../target/mips/insn-facts-words.tsv',
                          '../../target/mips/insn-facts-implicit.tsv',
                          '../../target/mips/tcg/meson.build',
                          '../../target/mips/tcg/translate.c',
                          '../../target/mips/tcg/mxu_translate.c',
                          '../../target/mips/tcg/micromips_translate.c.inc',
                          '../../target/mips/tcg/mips16e_translate.c.inc',
                          '../../target/mips/tcg/nanomips_translate.c.inc',
                          '../../target/mips/tcg/rel6.decode',
                          '../../target/mips/tcg/msa.decode',
                          '../../target/mips/tcg/vr54xx.decode')
  t += custom_target('champsim_tracer-sites-check',
                     output: 'champsim_tracer-sites-check.stamp',
                     command: [python, cst_gates / 'sites_check.py',
                               '--source-root', meson.project_source_root(),
                               '--target', 'riscv64', '--target', 'x86_64',
                               '--target', 'aarch64', '--target', 'mipsel'],
                     capture: true,
                     depend_files: cst_tables + cst_x86_tables + cst_a64_tables +
                                   cst_mips_tables + files(cst_gates / 'sites_check.py'),
                     build_by_default: true)
  t += custom_target('champsim_tracer-vocab-check',
                     output: 'champsim_tracer-vocab-check.stamp',
                     command: [python, cst_gates / 'vocab_check.py',
                               '--source-root', meson.project_source_root(),
                               '--target', 'riscv64', '--target', 'x86_64',
                               '--target', 'aarch64', '--target', 'mipsel',
                               '--vocab', cst_vocab],
                     capture: true,
                     depend_files: cst_tables + cst_x86_tables + cst_a64_tables +
                                   cst_mips_tables + cst_vocab +
                                   files(cst_gates / 'vocab_check.py'),
                     build_by_default: true)
  t += shared_module('champsim_tracer',
                     files('champsim_tracer/champsim_tracer.cc',
                           'champsim_tracer/champsim_tracer_context.cc',
                           'champsim_tracer/champsim_tracer_emit.cc',
                           'champsim_tracer/champsim_tracer_entry.cc',
                           'champsim_tracer/champsim_tracer_encode_cst.cc',
                           'champsim_tracer/champsim_tracer_static.cc',
                           'champsim_tracer/champsim_tracer_stats.cc',
                           'champsim_tracer/champsim_tracer_template.cc',
                           'champsim_tracer/champsim_tracer_vocab.cc',
                           'champsim_tracer/champsim_tracer_window.cc',
                           'champsim_tracer/champsim_tracer_writer.cc',
                           'champsim_tracer/champsim_tracer_wrongpath.cc'),
                     include_directories: 'champsim_tracer',
                     cpp_args: ['-idirafter', qemu_headers, '-Wall', '-Wextra'],
                     override_options: ['cpp_std=c++17'],
                     dependencies: glib)
endif

# ChampSim Tracer offline tools: each is one C++17 translation unit over the
# one reading of the wire, champsim_tracer/tools/cst_reader.h.  They read a
# finished container and never load into QEMU, so they include no QEMU header.
# PLAN 04 §1.2: "`contrib/plugins/champsim_tracer/tools/` | T11 | new:
# `cst_decode`, `cst_audit`, `cst_visualize`, `cst_attach`, `cst_referee.py`"
# PLAN 03 §T11: "consume the container; they never run in-process"
cst_tools = []
if get_option('plugins') and host_os != 'windows'
  cst_tools += executable('cst_decode',
                          files('champsim_tracer/tools/cst_decode.cc'),
                          include_directories: 'champsim_tracer/tools',
                          cpp_args: ['-Wall', '-Wextra'],
                          override_options: ['cpp_std=c++17'],
                          dependencies: threads)
  # PLAN 04 §4.2: "**`cst_audit`** (new): byte budget by section, rolling up
  # to 100 %."
  cst_tools += executable('cst_audit',
                          files('champsim_tracer/tools/cst_audit.cc'),
                          include_directories: 'champsim_tracer/tools',
                          cpp_args: ['-Wall', '-Wextra'],
                          override_options: ['cpp_std=c++17'],
                          dependencies: threads)
  # PLAN 04 §4.2: "**`cst_visualize`** (new): the metrics of the golden's
  # `visualizer.rst`."
  cst_tools += executable('cst_visualize',
                          files('champsim_tracer/tools/cst_visualize.cc'),
                          include_directories: 'champsim_tracer/tools',
                          cpp_args: ['-Wall', '-Wextra'],
                          override_options: ['cpp_std=c++17'],
                          dependencies: threads)
  # cst_attach runs inside a guest and reads no container.  This one is the host's own
  # program, for a guest of the host's architecture; any other guest's is built with that
  # guest's compiler, from the same file.
  # PLAN 04 §4.2: "**`cst_attach`** (new): writes the marker sequence into a program at its
  # entry."
  cst_tools += executable('cst_attach',
                          files('champsim_tracer/tools/cst_attach.cc'),
                          cpp_args: ['-Wall', '-Wextra'],
                          override_options: ['cpp_std=c++17'])
endif

if t.length() + cst_tools.length() > 0
  alias_target('contrib-plugins', t + cst_tools)
else
  run_target('contrib-plugins', command: find_program('true'))
endif

plugin_modules += t
