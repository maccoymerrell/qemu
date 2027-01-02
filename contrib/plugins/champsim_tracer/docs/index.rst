ChampSim Tracer
===============

ChampSim Tracer is a QEMU plugin that records what a program executes,
for simulators of processors.  It runs with QEMU's user-mode emulators,
which run one program, and with its system-mode emulators, where it
follows one marked program through a whole operating system.  It writes
a ``.cst`` file.

For every instruction a trace holds what a model of a machine needs in
order to execute it again:

* its opcode, in one vocabulary for all architectures, and its kind of
  branch;
* the registers it reads and writes, and which of its results depend on
  which of its inputs;
* every memory access, with address and size, and with the value if
  asked;
* the value each destination register ends with, if asked;
* for vector instructions, the lanes that were active and the lane each
  access fills or drains.

It holds this for two streams.  The **correct path** is what the program
executed.  The **wrong path** is what a processor would have fetched and
executed after each branch had it predicted the branch wrongly; the
tracer obtains it by running the guest's own code down the other side
and then undoing all of it.

A trace has a dictionary of the program's basic blocks and a stream of
their executions that refers to it.  :doc:`concepts` explains the parts,
and :doc:`format` defines every byte.

What a trace is for:

* **Caches and prefetchers.**  The address of every access, software
  prefetches and cache maintenance among them, with the accesses of the
  wrong path that pollute a real cache.
* **Branch prediction.**  The outcome and target of every branch, and
  what a misprediction would have fetched.
* **Value prediction.**  The values loaded, stored and computed.
* **Out-of-order cores.**  Registers, dependencies and vector lanes for
  a simulator, such as ChampSim, to schedule.

A trace says what executed and in which order, never when.  It has no
cycle counts and no pipeline state: time belongs to the simulator that
reads it.  :doc:`limitations` lists what else is outside it.

The guest architectures are x86-64, AArch64, RV64 and 32-bit
little-endian MIPS.

Three programs are built beside the plugin.  ``cst_decode`` prints a
trace as text, ``cst_audit`` accounts for its bytes, and ``cst_attach``
marks a program that cannot be rebuilt.  :doc:`validator` describes the
test suite.

ChampSim Tracer is written by Maccoy Merrell.

.. toctree::
   :maxdepth: 2
   :caption: Using the tracer

   concepts
   quickstart
   decoder
   visualizer
   validator
   troubleshooting
   limitations

.. toctree::
   :maxdepth: 2
   :caption: Internals

   architecture
   qemu_modifications
   extending

.. toctree::
   :maxdepth: 2
   :caption: Wire format

   format
   reference

.. only:: html

   Indices and tables
   ------------------

   * :ref:`genindex` — configuration options, wire-format names and
     other terms.
   * :ref:`search` — the text of every page.
