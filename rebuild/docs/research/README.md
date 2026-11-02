# Layer 2 research dossiers

Evidence gathered for Layer 2 (`../02_shape.md`, `../02a_qemu_interface.md`), one dossier per area.
They answer, reality-first, the questions in `RESEARCH_BRIEF.md`:
- what physically happens;
- what Layer 1 requires;
- what makes a recorded fact right or wrong;
- what QEMU knows and when;
- the evidence (lessons, failures, capabilities);
- the machinery that only compensates.

They are **evidence, not design**. The existing tracer appears in them only as evidence. Where a
dossier and a Layer 2 document disagree, the Layer 2 document records the decision and its reason.

| File | Area |
| --- | --- |
| `R1_what_an_instruction_is.md` | decode-time facts: class, registers, aliasing, dependencies, lanes, access shape, branch class, delay slots |
| `R2_what_an_instruction_did.md` | retirement: committed values, accesses, control flow, every retirement path in QEMU, REP/MOPS |
| `R3_fetch_stream_blocks.md` | true basic blocks, identity, the dictionary, TB vs BB |
| `R4_wrong_path.md` | the wrong path: stops, directions, values, containment |
| `R5_where_and_whose.md` | system mode: threads, address spaces, privilege, faults, interrupts, multi-vCPU |
| `R6_which_execution_and_user.md` | windows, SimPoint, termination, the full user-interaction surface |
| `R7_record_and_encoding.md` | the record a consumer receives, today's encoding, tester points a/b/c/e, database/columnar facts |
| `R8_lessons_and_golden_bugs.md` | previous-rebuild corrections, the golden-bug ledger, hard truths, dead rulings |
| `R9a_qemu_data_path.md` | QEMU modifications: data-path family, version contract |
| `R9b_qemu_wp_time_system.md` | QEMU modifications: wrong-path, time, system, lifecycle families |
| `R10_time_and_interrupts.md` | time and interrupts across a wrong-path excursion: the required end state, the load-bearing properties P1–P13, the candidate simplifications weighed, golden bugs |
| `R11_thread_identity.md` | thread identity from architectural state alone: the ruling history and every failed attempt, per-ISA signals, where events run out, constraints and hard cases |
