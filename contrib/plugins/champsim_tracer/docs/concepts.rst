What's in a ``.cst`` trace
==========================

A trace holds what a machine executing a program does, instruction by
instruction: which instructions ran, what registers they read and wrote, what
memory they touched, where each branch went, and what the machine would have
fetched had it mispredicted that branch.  It is the input of a
microarchitectural simulator.  This page says what the trace contains and what
each part means; :doc:`format` says how it is laid out in bytes, and
:doc:`reference` lists the names it uses.

The emulator is the instrument.  Every fact about an instruction comes from the
emulator's own decoding and execution of it, and what the emulator does for its
own purposes (its translation blocks, its temporaries) is no part of the trace.

The container
-------------

A ``.cst`` file is a tar archive of up to four members, each a stream of its
own:

- the **body**, the timeline: one record after another in the order things
  happened;
- the **templates**, the dictionary of the code the body refers to;
- the **header**: the ISA, the window, the command line, and the maps that name
  every number the other members use;
- the **mappings**: the pages mapped when the trace began.

The mappings member tells a simulator that starts in the middle of a program
which pages exist at that moment, and so which accesses fault.  In system mode
it gives the physical page of each as well.  It is a picture of one instant;
what the program maps later is in the execution.

A run writes one such file, or one for each region of a SimPoint schedule.  Each
stands alone: it has its own dictionary, its own header and its own branch
history, and nothing in it refers to another.

Templates
---------

A **basic block** runs from where control arrives (a branch's target, the
instruction after a branch, the start of a handler) to the next branch, that
branch included, and on MIPS its delay slot as well.  A **template** is the part
of a block that is the same each time it runs:

- the address, the bytes and the length of each instruction;
- its generic opcode, its branch type and its flags;
- its source and destination registers, as generic ids, and its immediate;
- its **dependency map**: which sources and which loads each destination
  depends on, which registers each address is computed from, and what each store
  takes its data from.

A block belongs to the program, not to the emulator, which translates code in
pieces of its own choosing.  A loop that runs a million times has one template.

A record names its template by id, never by address alone, because one address
can have several templates.  A program that rewrites its code gets a template
for each form of the block, and a form that comes back is the template it was
before.  Overlapping blocks, where a branch goes to the middle of another
block, are separate templates that end at the same instruction.

Bytes that do not decode to an instruction have a place in their block too,
with the opcode ``GEN_OP_UNKNOWN``.

With ``static_templates=1`` the dictionary also holds blocks that never ran: the
side a branch did not take, and what follows from there.  They serve a consumer
that forms wrong paths of its own.  No record names one.

Entries
-------

An **entry** is one uninterrupted stretch of one execution of a block.  It
names the template and the range of its instructions that ran, and carries what
is particular to that execution.

Most entries cover their whole block.  Where something takes execution away in
the middle, a fault, an interrupt or a change of address space, the entry ends
there.  When the block goes on, the rest of it is a second entry of the same
template that begins where the first ended.  The block itself is never cut into
a shorter template.  The direction and the target of the branch, and the wrong
path, are on the entry in which the branch executed.  A branch that executed
and whose destination was not observed is marked unresolved.

Here the disassembler shows one entry of a loop, with memory and register data
captured:

.. code-block:: sh

   qemu-x86_64 -seed 1 -pid 1000 \
       -plugin build/contrib/plugins/libchampsim_tracer.so,outfile=run,memdata=1,regdata=1 \
       ./loop
   build/contrib/plugins/cst_decode run.cst

.. code-block:: text

   ...
   ; ----- BB 3 entry pc=0x40100c insns=6 seq=4 tid=0 space=0 branch=not-taken target=0x40101e -----
   ; profile: exec_cp=3 exec_wp=11
   ; target[0]: pc=0x40100c taken_cp=2 nottaken_cp=1 taken_wp=11 nottaken_wp=0
   ; target[1]: pc=0x40101e taken_cp=1 nottaken_cp=2 taken_wp=0 nottaken_wp=0
   0x00000040100c: 48 8b 03                MOV  %gpr3 -> %gpr0[0x9/w8]  ld(0x402018)=0x9/w8  prof: memops_cp=3 memops_wp=11 pat=0x5 cp=[0x402008-0x402018] wp=[0x402020-0x402070]
   0x00000040100f: 48 01 c8                INT_ADD  %gpr0, %gpr1 -> %flags[0x206/w8], %gpr0[0xa/w8], %mflags[P]
   0x000000401012: 48 89 43 08             MOV  %gpr3, %gpr0 ->  st(0x402020)=0xa/w8  prof: memops_cp=3 memops_wp=11 pat=0x5 cp=[0x402010-0x402020] wp=[0x402028-0x402078]
   0x000000401016: 48 83 c3 08             INT_ADD  %gpr3, $8 -> %flags[0x212/w8], %gpr3[0x402020/w8], %mflags[-]
   0x00000040101a: ff c9                   DEC  %flags, %gpr1 -> %flags[0x246/w8], %gpr1[0x0/w8], %mflags[ZP]
   0x00000040101c: 75 ee                   BRANCH  %flags, %pc, $-18 ->  # 0x40101e not-taken
   ; ..... wp[0] BB 3 n_insns=6 -----
   0x00000040100c: 48 8b 03                MOV  %gpr3 -> %gpr0[0xa/w8]  ld(0x402020)=0xa/w8  prof: memops_cp=3 memops_wp=11 pat=0x5 cp=[0x402008-0x402018] wp=[0x402020-0x402070]
   ...

What an instruction's record carries
------------------------------------

**Registers.**  The sources are every register the architecture lets the
instruction read, and the destinations every register it may write, whether or
not this execution made use of them: a conditional move lists both of its
sources.  With ``regdata=1`` each destination has its value after the
instruction.  A source's value is not repeated: it is what the last write to
the register left.

**Memory accesses.**  Each access the instruction made has its address, its
size and its direction, and with ``memdata=1`` the value it moved.  An access
the architecture makes whole is one access, however the emulator performs it.
An x86-64 ``REP`` string instruction and an AArch64 memory copy or memory set
instruction are recorded one iteration to an entry, each with its own accesses
and values.

**Vector lanes.**  Each vector operand has a mask of the lanes this execution
used, computed from the predicate, mask or vector length in force, and each
access of a vector load or store has the lanes it filled or drained.

**The canonical flags.**  On x86-64 and AArch64 an instruction that writes the
condition flags carries zero, negative, carry, overflow and parity in one form
as well (:ref:`metaflags`).

**A value the tracer did not observe is absent.**  It is never guessed and
never written as zero.

**System calls in user mode.**  The operating system is outside the trace.  The
registers it changed are recorded as the system call's own destinations; the
memory it wrote is not recorded.  Where a signal starts or leaves its handler,
the registers the system changed are recorded as an update of the thread's
register file.

The wrong path
--------------

A frontend that mispredicts a branch fetches down a path that is later thrown
away.  Each entry in which a branch executed can carry that path: the one a
mispredict of that branch would have led to.  It is chosen from what the program
did, never from a model of a predictor:

- for a conditional branch, the side it did not take;
- for an indirect branch or a return, the target it has gone to most often other
  than this one, and the fall-through where there is none yet;
- for a direct jump or call, a system call or an exception return, the
  instructions after it, which a frontend fetches when it does not know a branch
  is there.

An iteration of ``REP`` or of a memory copy has none.

The emulator executes the path for the trace and then undoes it.  The blocks on
it carry the same facts as any other, with addresses always recorded and values
under ``wp_memdata`` and ``wp_regdata``, and each branch on it goes where it
evaluates to.  Nothing the path does reaches the program: its stores are seen by
its own later loads alone.  An instruction on it that would raise an exception
is marked, and the path goes on after it.

A wrong path ends for one of two reasons, and the trace says which: it has
executed ``wpdepth`` instructions and come to the end of its block, or the next
fetch would have faulted.

The wrong path is a layer over the correct path.  It is a section of its own in
the entry, it changes nothing the correct path's records say, and a consumer
that does not want it skips the section unread.

The profile
-----------

Each template ends with a summary of the whole run: how often the block
executed on each path, where its branch went and how often, and for each
instruction that accessed memory the number of accesses, the range of addresses
and an access-pattern class (:ref:`mem-access-pattern`).  Everything in it is a
sum over the entries.  It is there to let a tool look at a trace without reading
the body, and a consumer may ignore it.

Threads and program order
-------------------------

Each entry belongs to a guest thread.  Within one thread the entries are in
program order.  Between threads the order is the one in which the tracer
received them, and nothing is claimed by it.  A thread id names a thread of the
guest, never a processor: a thread that moves to another vCPU keeps its id.

A thread's whole register file is recorded at its first appearance in a trace,
so a simulator can start it from there.

In user mode a thread is one the program made, and its end is recorded.  System
mode has to find the threads from what the machine does, as the next section
describes.

System mode
-----------

Under ``qemu-system-<target>`` the tracer follows one program inside a whole
operating system, and the kernel's work for that program is part of the trace.
Four notions appear that user mode does not need.

**What is traced: content at an address.**  The program runs a START marker, a
short sequence of instructions with a fixed encoding, and the tracer latches the
virtual address it ran at.  From then on, at every change of address space, the
tracer reads that address.  A context in which it finds the marker's bytes is
traced; any other is not.  No process id, address-space number or page-table
address decides it.  The consequence is that whatever maps the same bytes at the
same address is traced, a second process included (:ref:`limits-one-process`).
``policy=trace-all`` traces every context from the first START on instead.
Before a window opens nothing is recorded.

**Threads.**  The machine has no register that names a thread.  A thread is
one context of execution from its beginning to its end, and what every
operating system gives each is a stack of its own: no two live threads run on
one stack.  A thread is therefore followed by its stack.  Inside the kernel a
load of the stack pointer with another thread's is a switch, and the work that
follows belongs to the thread that was left resting there.  A return to user
resumes the thread that entered the kernel at that stack pointer in that
address space, and a kernel's work belongs to the thread that entered.  A
thread traced in system mode is the thread a user-mode trace of the same
program shows, whole, with its kernel work added one level deeper.

**Nesting depth.**  An exception takes its thread one level deeper, and the
return brings it back.  The handler's blocks are recorded in program order at
their depth, between the part of the interrupted block that ran before and the
part that ran after.  Each instruction's ``CST_INSN_FLAG_SYSTEM`` says whether
its block lies in the kernel's part of the address space.

**The address space.**  Each entry's address space is the root of the page
tables in force, and a change is recorded where it happens.  Two processes that
use the same virtual address are told apart by it.

Interrupts come from devices and timers and have nothing to do with the program
they interrupt.  Their handlers are left out unless ``interrupts=1`` asks for
them; the interrupted block goes on in a second entry.  Handlers of faults,
which the program caused, are recorded unless ``faults=0``.  Requests to block
devices are recorded where they are issued and where they complete, each with
the thread that issued it where that was observed, and without the data moved.

A wrong path from kernel code follows the same rules.  A wrong path runs at the
privilege of the branch it follows and never changes it: it ends where its next
fetch would be refused at that privilege.

What a trace is for
-------------------

A trace drives a simulator of caches, TLBs, branch predictors, prefetchers,
value predictors and out-of-order cores.  Each of these finds what it needs in
the record: addresses and values, resolved branches and the path behind each
mispredict, registers and dependencies, vector lanes, privilege and address
space.

It is not a record of time.  A trace says what executed, never when: it holds no
cycles, no latencies and no pipeline state, and the order of entries from two
processors is no measurement.  Time is the simulator's to supply.  A trace also
holds no predictor, cache or replacement policy: a wrong path is where one
mispredicted branch would have led, not a claim that some predictor would have
mispredicted it.
