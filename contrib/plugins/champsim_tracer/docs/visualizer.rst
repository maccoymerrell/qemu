Visualizer
==========

.. index::
   single: cst_visualize
   single: visualizer

``cst_visualize`` draws one characteristic of a ``.cst`` trace against the
trace's own length: the mix of branches, of opcodes and of access
patterns, what a branch predictor, a branch target buffer and a cache of a
stated size make of it, how deep its dependency chains run, how large its
working set is, and what its wrong paths cost.  It is the third program
built beside the plugin, after :doc:`cst_decode and cst_audit <decoder>`,
and like them it reads the container and nothing else: it never loads into
QEMU and needs no part of a run but its trace.

A chart is an SVG picture, or with ``--csv`` the table of the numbers the
picture draws.  The tool reads a trace once, front to back, one entry at a
time, and holds no more of it than the entry in hand and the state of its
models, so a trace of hundreds of megabytes is drawn in tens of megabytes
of memory.

Building and invoking
---------------------

``ninja -C build contrib-plugins`` builds ``build/contrib/plugins/cst_visualize``
with the plugin and the other tools.

.. code-block:: console

   $ build/contrib/plugins/cst_visualize -m branch_dir -o branch_dir.svg run.cst
   $ build/contrib/plugins/cst_visualize -m cache_miss --cache-assoc 1,4,16 -o miss.svg run.cst
   $ mkdir charts && build/contrib/plugins/cst_visualize -m all -o charts run.cst
   $ build/contrib/plugins/cst_visualize -m gen_op --csv run.cst | head

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Option
     - Meaning
   * - ``-m METRIC``
     - the metric to draw, required; ``all`` draws every metric the trace
       has the records for (`What each metric needs from the trace`_)
   * - ``-o OUT``
     - the file to write; absent or ``-``, the standard output.  Under
       ``-m all`` it is a directory, which must exist and is required: one
       file per metric goes into it, ``<metric>.svg`` or ``<metric>.csv``
   * - ``--csv``
     - write the table in place of the picture (`The table`_)
   * - ``--bins N``
     - the most bins the trace is laid on (200; at least 2)
   * - ``--width W``, ``--height H``
     - the picture's size in pixels (960 by 540; at least 320 by 240)
   * - ``--title T``
     - a title in place of the chart's own
   * - ``--name NAME``
     - the name ahead of the title, in place of the trace's file name, or
       of ``aggregate`` when several traces are drawn as one
   * - ``--top-k N``
     - the layers ``gen_op`` and ``gen_reg`` keep under their own names (8);
       the rest are drawn as one layer, ``other``
   * - ``--hist-tail-pct P``
     - the share of a distribution, in percent, below which its last bars
       are drawn as one (1.0; 0 keeps every bar)
   * - ``--warmup-bins N``
     - the leading bins the vertical scale of a line chart leaves out (0)
   * - ``--aggregate``, ``--weights W,..``
     - `Aggregate mode`_

The options of the models are in `Model-parameter options`_.  A number
that is not one, an option or a metric the tool does not have, ``-m all``
without a directory and a command line that names no trace end the run
with the usage text.

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Exit
     - Meaning
   * - 0
     - every chart asked for was written
   * - 1
     - the trace is malformed; the message is the reader's, as
       ``cst_decode`` gives it
   * - 2
     - a usage error, or a file that could not be written

The axis
--------

The horizontal axis of every chart is the trace's position in
correct-path instructions.  An entry advances it by the instructions of
its range, ``bb_stop - bb_start``, so the position of an instruction is
the number of correct-path instructions the trace holds ahead of it;
wrong-path instructions never advance it.  What a chart counts of a
wrong path is laid at the position of the last instruction of the entry
the wrong path hangs from.

The axis is cut into bins of equal width.  The width starts at one
instruction and doubles, the bins merging in pairs, whenever the trace
grows past the last bin, so the width is the smallest power of two that
lays the trace on at most ``--bins`` bins and the tool never needs the
trace's length before it starts.  The last bin ends where the trace ends.

Metrics
-------

A chart has one or more panes.  A pane is one of three kinds: layers
stacked to the whole of each bin, lines over the bins, or the bars of a
distribution that has no axis of positions.  Two metrics are canvases,
pictures of positions without a table.

Mixes (stacked layers)
~~~~~~~~~~~~~~~~~~~~~~

Each bin is drawn as the share each layer has of it.

``branch_dir``
   The terminators with a recorded outcome, by class: ``cond taken`` and
   ``cond not taken`` for every instruction with the conditional flag, a
   conditional trap among them; then by kind ``rep``, ``syscall`` and
   ``eret``; ``return`` for the return flag, a return-and-call included;
   ``call`` and ``jump`` for the direct kind, ``indirect call`` and
   ``indirect jump`` for the rest.  One pane for the correct path and one
   for the terminators of the wrong-path blocks.

``mem_pat``
   Every instruction, by the pattern of the addresses it accesses:
   ``none`` for an instruction that made no access, else the worst class
   of its accesses among ``regular``, ``irregular`` and ``random``.  The
   class of an access is the two tests the template profile block uses
   (:doc:`format`), run over the last six addresses of that instruction of
   that template: equal magnitudes of the last two differences are
   regular, equal magnitudes at a deeper level of differences or a
   geometric progression irregular, anything else random; an
   instruction's first two accesses are regular.  One pane for each path.

``gen_op``
   The correct-path instructions by generic opcode.

``gen_reg``
   The destination registers the correct-path instructions write, by
   generic register; the flags register, the program counter and the zero
   register are left out.

``user_kernel``
   The correct-path instructions by the ``SYSTEM`` flag of their block:
   ``user`` and ``kernel``.

``asid_timeline``
   The correct-path instructions by address space, ``space N`` for the
   ``N``-th the trace names.

``wp_termination``
   The wrong paths by what ended them: ``no fetch`` where the first fetch
   would fault and the chain is empty, ``translation stop`` where a later
   fetch would, ``completed`` for every other.  Where the trace's command
   line states ``wpdepth``, a chain that ran fewer instructions than the
   budget and records no fetch fault is drawn apart, as ``short of
   budget``: a trace of this tracer has none.

Models (lines)
~~~~~~~~~~~~~~

The models are the smallest that give a trace a shape to look at; a
simulator's own are what a study uses.  Each has two panes: one whose
model sees the correct path alone, and one whose model the wrong path
also trains or fills, while only correct-path events are counted in
either.

``branch_mpki``
   Mispredictions of a gshare predictor per 1000 instructions, one line
   for each history length of ``--history``.  The predictor is a table of
   ``2^B`` two-bit counters (``--pht-bits``), each starting weakly not
   taken; the index is ``pc ^ (pc >> 2) ^ (pc >> 17)`` exclusive-ored with
   the last ``L`` outcomes; it predicts and is trained at every
   conditional terminator with an outcome.

``btb_miss``
   The share of taken terminators a branch target buffer did not hold with
   the target they went to, one line for each size of ``--btb-entries``.
   The buffer is fully associative and replaces its least recently used
   entry; a lookup installs or refreshes its branch whatever it found.

``cache_miss``
   The share of the lines accessed that a cache did not hold, one line for
   each associativity of ``--cache-assoc``.  The cache has
   ``--cache-sets`` sets of lines of ``--cache-block-size`` bytes, a line
   being qualified by its address space; an access touches every line
   from its first byte to its last, 64 at most.

``wp_insns``, ``wp_memops``
   The wrong-path instructions, or the memory accesses they made, that a
   machine with the gshare predictor would have executed in vain, per
   1000 instructions: the wrong path of a conditional terminator is
   counted where the predictor mispredicts that terminator.

``wp_divergence``
   How far down a wrong path the predictor would itself have gone: the
   instructions of the chain's blocks through the first whose recorded
   direction the predictor, carrying the history of the walk, predicts
   otherwise.  The least, the median, the mean and the greatest of the
   chains of each bin, under the first history length of ``--history``.

``dep_depth``, ``ilp``
   The trace cut into windows of ``--rob-size`` instructions, each
   scheduled as a machine with perfect renaming and no limit of width
   would: an instruction issues one cycle after the last of the writers
   of its source registers, per thread, and of the stores to the
   addresses it loads.  ``dep_depth`` draws the cycles a window takes,
   ``ilp`` the instructions per cycle and, as bars, the instructions by
   the cycle they issue in.

``working_set``
   The distinct lines, and against the right-hand axis the distinct 4 KiB
   pages, accessed in the last ``--ws-window`` instructions.

``fault_rate``
   Starts of fault handling per 1000 instructions, an entry at a nesting
   depth above its thread's last being a start; and the mean and the
   greatest depth of the entries handled at a depth above zero.

``thread_switch``
   The thread records that name another thread than the one before; and
   against the right-hand axis the distinct threads of each bin.

``devio_queue``
   The disk requests open at once, at their peak in each bin; and the
   bytes issued, read and written.

``ws_divergence``
   The distinct virtual pages and the distinct physical pages accessed in
   the last ``--ws-window`` instructions.

``translation_churn``
   Per 1000 instructions, the virtual pages seen with a physical page for
   the first time, and those seen with another than the last.

Distributions (bars)
~~~~~~~~~~~~~~~~~~~~

Where the bars are of counts that range widely (targets, distances,
latencies) a count falls in the bar of its power of two: ``0``, ``1``,
``2-3``, ``4-7`` and so on.

``bb_length``
   The templates by their number of instructions, one bar for each
   length, and the same weighted by the correct-path executions that
   enter them at their first instruction.

``indirect_targets``
   The indirect terminators by the number of distinct targets each went
   to, counted to 32, once for each branch and weighted by its executions.

``branch_entropy``
   The conditional terminators by the entropy of their direction, in
   tenths of a bit, once for each branch and weighted by its executions.

``reuse_distance``
   The line accesses by the number of distinct other lines accessed since
   the line was last, ``cold`` for a line's first.

``devio_latency``
   The disk requests by the instructions between their start and their
   completion.

Canvases
~~~~~~~~

``devio_lba``
   The disk blocks of the requests, ascending, against the position the
   requests were issued at, reads and writes told apart.

``pagemap``
   The virtual pages in the order they were first accessed, against
   position, coloured by the address space that accessed them and
   outlined where the physical page behind one is another than at its
   last access.

A canvas has 256 rows at most: rows merge in pairs as the bins do.

What each metric needs from the trace
-------------------------------------

.. list-table::
   :header-rows: 1
   :widths: 46 54

   * - Metrics
     - Drawn by ``-m all`` when
   * - ``wp_insns``, ``wp_memops``, ``wp_divergence``, ``wp_termination``
     - the header has ``CST_FLAG_WP``
   * - ``devio_queue``, ``devio_latency``, ``devio_lba``
     - the trace's map of body tags has the device records, as every
       system-mode trace's has; without ``devio=1`` the charts are empty
   * - ``ws_divergence``, ``translation_churn``, ``pagemap``
     - the header has ``CST_FLAG_PHYSADDR``
   * - every other
     - always

A metric asked for by name is drawn whatever the trace holds.  The
wrong-path panes of the other metrics are empty for a trace without a
wrong path; ``fault_rate`` and the ``kernel`` layer need a system-mode
trace, and ``cache_miss``, ``working_set``, ``reuse_distance`` and
``mem_pat`` need nothing but the addresses every trace carries.

The table
---------

``--csv`` writes the numbers of a chart, one line for each bin of each
series and one for each bar:

.. code-block:: text

   pane,series,segment,bin,ins_start,ins_end,value
   "correct path","cond taken","solo",0,0,4,0
   "correct path","cond taken","solo",1,4,8,0
   "static templates","count",,"1",,,9
   "static templates","count",,"2",,,12

``segment`` is the trace's file name without ``.cst``.  ``ins_start`` and
``ins_end`` are the bin's positions, the end one past its last
instruction, and the last bin's end is the trace's.  A bar's line has its
label in the ``bin`` column and no positions.  A stacked
pane's values are counts, not shares; a rate with nothing to divide by is
``nan``.  ``--top-k`` and ``--hist-tail-pct`` fold a table as they fold a
picture.  A canvas has no table: asked for one by name the tool says so
and exits 2, and ``-m all --csv`` names it and leaves it out.

The warmup marker
-----------------

A trace whose header places a warmup boundary inside it
(``warmup_end_trace_insn_idx``) is drawn whole, with a dashed rule at the
boundary.  ``--warmup-bins`` is another matter: it keeps the first bins,
where every model is cold, from setting the vertical scale of a line
chart, and shades them.

Model-parameter options
-----------------------

.. list-table::
   :header-rows: 1
   :widths: 30 16 54

   * - Option
     - Default
     - Meaning
   * - ``--history L,..``
     - ``0,8,16``
     - the history lengths of the gshare predictor, in outcomes
   * - ``--pht-bits B``
     - 14
     - the predictor has ``2^B`` counters (28 at most)
   * - ``--btb-entries N,..``
     - ``256,1024,4096``
     - the sizes of the branch target buffer
   * - ``--cache-block-size B``
     - 64
     - the bytes of a line, for the cache, the working set and the reuse
       distance
   * - ``--cache-sets S``
     - 64
     - the sets of the cache
   * - ``--cache-assoc A,..``
     - ``1,2,4,8``
     - the ways of the cache
   * - ``--cache-policy``
     - ``lru``
     - what a full set gives up: ``lru`` the way used longest ago,
       ``fifo`` the way filled longest ago, ``random`` a way picked by a
       fixed pseudo-random sequence
   * - ``--ws-window N``
     - 100000
     - the instructions a working set looks back over
   * - ``--rob-size N``
     - 256
     - the instructions of a scheduling window

Aggregate mode
--------------

Several traces on one command line, or ``--aggregate``, are the regions
of one program drawn as one chart: the SimPoint traces of a schedule.
The traces are ordered by the ``start_insn`` of their headers.  Each has
a weight: its header's ``simpoint_weight``, or the one ``--weights``
gives it in the order of the command line; the weights are scaled to sum
to one, and are equal where none is stated.

Each trace is read by itself, with models of its own, and becomes one
segment of the axis:

* its axis starts at its warmup boundary.  What lies ahead of the
  boundary trains the models and is in no bin and no bar, so a segment
  shows the region a simulator would measure.  A trace that placed no
  boundary is all warmup: the tool says so and draws nothing of it;
* it is laid on ``--bins`` times its weight bins, four at least, so the
  width of a segment in the picture is its share of the program;
* a distribution is drawn as the sum over the traces of each one's
  shares times its weight, one layer for each trace.

In the table a segment's lines carry the trace's file name, without
``.cst``, in the ``segment`` column and count their bins from zero, and
the bars carry it as their series.  A canvas is one trace's view: it is
left out, and named as left out where a trace has the records for it.

Checking the tool
-----------------

The validator's ``visualize`` module (:ref:`validator-modules`) holds
every table the tool writes to the same metric counted from the decoded
trace by a program of its own, bin for bin and bar for bar.
