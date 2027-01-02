/*
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019, Linaro
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef QEMU_QEMU_PLUGIN_H
#define QEMU_QEMU_PLUGIN_H

#include <glib.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>

/*
 * For best performance, build the plugin with -fvisibility=hidden so that
 * QEMU_PLUGIN_LOCAL is implicit. Then, just mark qemu_plugin_install with
 * QEMU_PLUGIN_EXPORT. For more info, see
 *   https://gcc.gnu.org/wiki/Visibility
 */
#if defined _WIN32 || defined __CYGWIN__
  #ifdef CONFIG_PLUGIN
    #define QEMU_PLUGIN_EXPORT __declspec(dllimport)
    #define QEMU_PLUGIN_API __declspec(dllexport)
  #else
    #define QEMU_PLUGIN_EXPORT __declspec(dllexport)
    #define QEMU_PLUGIN_API __declspec(dllimport)
  #endif
  #define QEMU_PLUGIN_LOCAL
#else
  #define QEMU_PLUGIN_EXPORT __attribute__((visibility("default")))
  #define QEMU_PLUGIN_LOCAL  __attribute__((visibility("hidden")))
  #define QEMU_PLUGIN_API
#endif

/**
 * typedef qemu_plugin_id_t - Unique plugin ID
 */
typedef uint64_t qemu_plugin_id_t;

/*
 * Versioning plugins:
 *
 * The plugin API will pass a minimum and current API version that
 * QEMU currently supports. The minimum API will be incremented if an
 * API needs to be deprecated.
 *
 * The plugins export the API they were built against by exposing the
 * symbol qemu_plugin_version which can be checked.
 *
 * version 2:
 * - removed qemu_plugin_n_vcpus and qemu_plugin_n_max_vcpus
 * - Remove qemu_plugin_register_vcpu_{tb, insn, mem}_exec_inline.
 *   Those functions are replaced by *_per_vcpu variants, which guarantee
 *   thread-safety for operations.
 *
 * version 3:
 * - modified arguments and return value of qemu_plugin_insn_data to copy
 *   the data into a user-provided buffer instead of returning a pointer
 *   to the data.
 *
 * version 4:
 * - added qemu_plugin_read_memory_vaddr
 *
 * version 5:
 * - added the ChampSim Tracer instrument interface: the decode facts,
 *   the execution facts, the event queue, the state view, the speculative
 *   session, the never-split sequences and the lifecycle hooks.
 *   PLAN 04 §1.2: "`QEMU_PLUGIN_VERSION` bumped once for the rebuild"
 */

extern QEMU_PLUGIN_EXPORT int qemu_plugin_version;

#define QEMU_PLUGIN_VERSION 5

/**
 * struct qemu_info_t - system information for plugins
 *
 * This structure provides for some limited information about the
 * system to allow the plugin to make decisions on how to proceed. For
 * example it might only be suitable for running on some guest
 * architectures or when under full system emulation.
 */
typedef struct qemu_info_t {
    /** @target_name: string describing architecture */
    const char *target_name;
    /** @version: minimum and current plugin API level */
    struct {
        int min;
        int cur;
    } version;
    /** @system_emulation: is this a full system emulation? */
    bool system_emulation;
    union {
        /** @system: information relevant to system emulation */
        struct {
            /** @system.smp_vcpus: initial number of vCPUs */
            int smp_vcpus;
            /** @system.max_vcpus: maximum possible number of vCPUs */
            int max_vcpus;
        } system;
    };
} qemu_info_t;

/**
 * qemu_plugin_install() - Install a plugin
 * @id: this plugin's opaque ID
 * @info: a block describing some details about the guest
 * @argc: number of arguments
 * @argv: array of arguments (@argc elements)
 *
 * All plugins must export this symbol which is called when the plugin
 * is first loaded. Calling qemu_plugin_uninstall() from this function
 * is a bug.
 *
 * Note: @info is only live during the call. Copy any information we
 * want to keep. @argv remains valid throughout the lifetime of the
 * loaded plugin.
 *
 * Return: 0 on successful loading, !0 for an error.
 */
QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv);

/**
 * typedef qemu_plugin_simple_cb_t - simple callback
 * @id: the unique qemu_plugin_id_t
 *
 * This callback passes no information aside from the unique @id.
 */
typedef void (*qemu_plugin_simple_cb_t)(qemu_plugin_id_t id);

/**
 * typedef qemu_plugin_udata_cb_t - callback with user data
 * @id: the unique qemu_plugin_id_t
 * @userdata: a pointer to some user data supplied when the callback
 * was registered.
 */
typedef void (*qemu_plugin_udata_cb_t)(qemu_plugin_id_t id, void *userdata);

/**
 * typedef qemu_plugin_vcpu_simple_cb_t - vcpu callback
 * @id: the unique qemu_plugin_id_t
 * @vcpu_index: the current vcpu context
 */
typedef void (*qemu_plugin_vcpu_simple_cb_t)(qemu_plugin_id_t id,
                                             unsigned int vcpu_index);

/**
 * typedef qemu_plugin_vcpu_udata_cb_t - vcpu callback
 * @vcpu_index: the current vcpu context
 * @userdata: a pointer to some user data supplied when the callback
 * was registered.
 */
typedef void (*qemu_plugin_vcpu_udata_cb_t)(unsigned int vcpu_index,
                                            void *userdata);

/**
 * qemu_plugin_uninstall() - Uninstall a plugin
 * @id: this plugin's opaque ID
 * @cb: callback to be called once the plugin has been removed
 *
 * Do NOT assume that the plugin has been uninstalled once this function
 * returns. Plugins are uninstalled asynchronously, and therefore the given
 * plugin receives callbacks until @cb is called.
 *
 * Note: Calling this function from qemu_plugin_install() is a bug.
 */
QEMU_PLUGIN_API
void qemu_plugin_uninstall(qemu_plugin_id_t id, qemu_plugin_simple_cb_t cb);

/**
 * qemu_plugin_reset() - Reset a plugin
 * @id: this plugin's opaque ID
 * @cb: callback to be called once the plugin has been reset
 *
 * Unregisters all callbacks for the plugin given by @id.
 *
 * Do NOT assume that the plugin has been reset once this function returns.
 * Plugins are reset asynchronously, and therefore the given plugin receives
 * callbacks until @cb is called.
 */
QEMU_PLUGIN_API
void qemu_plugin_reset(qemu_plugin_id_t id, qemu_plugin_simple_cb_t cb);

/**
 * qemu_plugin_register_vcpu_init_cb() - register a vCPU initialization callback
 * @id: plugin ID
 * @cb: callback function
 *
 * The @cb function is called every time a vCPU is initialized.
 *
 * See also: qemu_plugin_register_vcpu_exit_cb()
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_init_cb(qemu_plugin_id_t id,
                                       qemu_plugin_vcpu_simple_cb_t cb);

/**
 * qemu_plugin_register_vcpu_exit_cb() - register a vCPU exit callback
 * @id: plugin ID
 * @cb: callback function
 *
 * The @cb function is called every time a vCPU exits.
 *
 * See also: qemu_plugin_register_vcpu_init_cb()
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_exit_cb(qemu_plugin_id_t id,
                                       qemu_plugin_vcpu_simple_cb_t cb);

/**
 * qemu_plugin_register_vcpu_idle_cb() - register a vCPU idle callback
 * @id: plugin ID
 * @cb: callback function
 *
 * The @cb function is called every time a vCPU idles.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_idle_cb(qemu_plugin_id_t id,
                                       qemu_plugin_vcpu_simple_cb_t cb);

/**
 * qemu_plugin_register_vcpu_resume_cb() - register a vCPU resume callback
 * @id: plugin ID
 * @cb: callback function
 *
 * The @cb function is called every time a vCPU resumes execution.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_resume_cb(qemu_plugin_id_t id,
                                         qemu_plugin_vcpu_simple_cb_t cb);

/** struct qemu_plugin_tb - Opaque handle for a translation block */
struct qemu_plugin_tb;
/** struct qemu_plugin_insn - Opaque handle for a translated instruction */
struct qemu_plugin_insn;
/** struct qemu_plugin_scoreboard - Opaque handle for a scoreboard */
struct qemu_plugin_scoreboard;

/**
 * typedef qemu_plugin_u64 - uint64_t member of an entry in a scoreboard
 *
 * This field allows to access a specific uint64_t member in one given entry,
 * located at a specified offset. Inline operations expect this as entry.
 */
typedef struct {
    struct qemu_plugin_scoreboard *score;
    size_t offset;
} qemu_plugin_u64;

/**
 * enum qemu_plugin_cb_flags - type of callback
 *
 * @QEMU_PLUGIN_CB_NO_REGS: callback does not access the CPU's regs
 * @QEMU_PLUGIN_CB_R_REGS: callback reads the CPU's regs
 * @QEMU_PLUGIN_CB_RW_REGS: callback reads and writes the CPU's regs
 *
 * Note: currently QEMU_PLUGIN_CB_RW_REGS is unused, plugins cannot change
 * system register state.
 */
enum qemu_plugin_cb_flags {
    QEMU_PLUGIN_CB_NO_REGS,
    QEMU_PLUGIN_CB_R_REGS,
    QEMU_PLUGIN_CB_RW_REGS,
};

enum qemu_plugin_mem_rw {
    QEMU_PLUGIN_MEM_R = 1,
    QEMU_PLUGIN_MEM_W,
    QEMU_PLUGIN_MEM_RW,
};

enum qemu_plugin_mem_value_type {
    QEMU_PLUGIN_MEM_VALUE_U8,
    QEMU_PLUGIN_MEM_VALUE_U16,
    QEMU_PLUGIN_MEM_VALUE_U32,
    QEMU_PLUGIN_MEM_VALUE_U64,
    QEMU_PLUGIN_MEM_VALUE_U128,
};

/* typedef qemu_plugin_mem_value - value accessed during a load/store */
typedef struct {
    enum qemu_plugin_mem_value_type type;
    union {
        uint8_t u8;
        uint16_t u16;
        uint32_t u32;
        uint64_t u64;
        struct {
            uint64_t low;
            uint64_t high;
        } u128;
    } data;
} qemu_plugin_mem_value;

/**
 * enum qemu_plugin_cond - condition to enable callback
 *
 * @QEMU_PLUGIN_COND_NEVER: false
 * @QEMU_PLUGIN_COND_ALWAYS: true
 * @QEMU_PLUGIN_COND_EQ: is equal?
 * @QEMU_PLUGIN_COND_NE: is not equal?
 * @QEMU_PLUGIN_COND_LT: is less than?
 * @QEMU_PLUGIN_COND_LE: is less than or equal?
 * @QEMU_PLUGIN_COND_GT: is greater than?
 * @QEMU_PLUGIN_COND_GE: is greater than or equal?
 */
enum qemu_plugin_cond {
    QEMU_PLUGIN_COND_NEVER,
    QEMU_PLUGIN_COND_ALWAYS,
    QEMU_PLUGIN_COND_EQ,
    QEMU_PLUGIN_COND_NE,
    QEMU_PLUGIN_COND_LT,
    QEMU_PLUGIN_COND_LE,
    QEMU_PLUGIN_COND_GT,
    QEMU_PLUGIN_COND_GE,
};

/**
 * typedef qemu_plugin_vcpu_tb_trans_cb_t - translation callback
 * @id: unique plugin id
 * @tb: opaque handle used for querying and instrumenting a block.
 */
typedef void (*qemu_plugin_vcpu_tb_trans_cb_t)(qemu_plugin_id_t id,
                                               struct qemu_plugin_tb *tb);

/**
 * qemu_plugin_register_vcpu_tb_trans_cb() - register a translate cb
 * @id: plugin ID
 * @cb: callback function
 *
 * The @cb function is called every time a translation occurs. The @cb
 * function is passed an opaque qemu_plugin_type which it can query
 * for additional information including the list of translated
 * instructions. At this point the plugin can register further
 * callbacks to be triggered when the block or individual instruction
 * executes.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_tb_trans_cb(qemu_plugin_id_t id,
                                           qemu_plugin_vcpu_tb_trans_cb_t cb);

/**
 * qemu_plugin_register_vcpu_tb_exec_cb() - register execution callback
 * @tb: the opaque qemu_plugin_tb handle for the translation
 * @cb: callback function
 * @flags: does the plugin read or write the CPU's registers?
 * @userdata: any plugin data to pass to the @cb?
 *
 * The @cb function is called every time a translated unit executes.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_tb_exec_cb(struct qemu_plugin_tb *tb,
                                          qemu_plugin_vcpu_udata_cb_t cb,
                                          enum qemu_plugin_cb_flags flags,
                                          void *userdata);

/**
 * qemu_plugin_register_vcpu_tb_exec_cond_cb() - register conditional callback
 * @tb: the opaque qemu_plugin_tb handle for the translation
 * @cb: callback function
 * @cond: condition to enable callback
 * @entry: first operand for condition
 * @imm: second operand for condition
 * @flags: does the plugin read or write the CPU's registers?
 * @userdata: any plugin data to pass to the @cb?
 *
 * The @cb function is called when a translated unit executes if
 * entry @cond imm is true.
 * If condition is QEMU_PLUGIN_COND_ALWAYS, condition is never interpreted and
 * this function is equivalent to qemu_plugin_register_vcpu_tb_exec_cb.
 * If condition QEMU_PLUGIN_COND_NEVER, condition is never interpreted and
 * callback is never installed.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_tb_exec_cond_cb(struct qemu_plugin_tb *tb,
                                               qemu_plugin_vcpu_udata_cb_t cb,
                                               enum qemu_plugin_cb_flags flags,
                                               enum qemu_plugin_cond cond,
                                               qemu_plugin_u64 entry,
                                               uint64_t imm,
                                               void *userdata);

/**
 * enum qemu_plugin_op - describes an inline op
 *
 * @QEMU_PLUGIN_INLINE_ADD_U64: add an immediate value uint64_t
 * @QEMU_PLUGIN_INLINE_STORE_U64: store an immediate value uint64_t
 */

enum qemu_plugin_op {
    QEMU_PLUGIN_INLINE_ADD_U64,
    QEMU_PLUGIN_INLINE_STORE_U64,
};

/**
 * qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu() - execution inline op
 * @tb: the opaque qemu_plugin_tb handle for the translation
 * @op: the type of qemu_plugin_op (e.g. ADD_U64)
 * @entry: entry to run op
 * @imm: the op data (e.g. 1)
 *
 * Insert an inline op on a given scoreboard entry.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(
    struct qemu_plugin_tb *tb,
    enum qemu_plugin_op op,
    qemu_plugin_u64 entry,
    uint64_t imm);

/**
 * qemu_plugin_register_vcpu_insn_exec_cb() - register insn execution cb
 * @insn: the opaque qemu_plugin_insn handle for an instruction
 * @cb: callback function
 * @flags: does the plugin read or write the CPU's registers?
 * @userdata: any plugin data to pass to the @cb?
 *
 * The @cb function is called every time an instruction is executed
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_insn_exec_cb(struct qemu_plugin_insn *insn,
                                            qemu_plugin_vcpu_udata_cb_t cb,
                                            enum qemu_plugin_cb_flags flags,
                                            void *userdata);

/**
 * qemu_plugin_register_vcpu_insn_exec_cond_cb() - conditional insn execution cb
 * @insn: the opaque qemu_plugin_insn handle for an instruction
 * @cb: callback function
 * @flags: does the plugin read or write the CPU's registers?
 * @cond: condition to enable callback
 * @entry: first operand for condition
 * @imm: second operand for condition
 * @userdata: any plugin data to pass to the @cb?
 *
 * The @cb function is called when an instruction executes if
 * entry @cond imm is true.
 * If condition is QEMU_PLUGIN_COND_ALWAYS, condition is never interpreted and
 * this function is equivalent to qemu_plugin_register_vcpu_insn_exec_cb.
 * If condition QEMU_PLUGIN_COND_NEVER, condition is never interpreted and
 * callback is never installed.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_insn_exec_cond_cb(
    struct qemu_plugin_insn *insn,
    qemu_plugin_vcpu_udata_cb_t cb,
    enum qemu_plugin_cb_flags flags,
    enum qemu_plugin_cond cond,
    qemu_plugin_u64 entry,
    uint64_t imm,
    void *userdata);

/**
 * qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu() - insn exec inline op
 * @insn: the opaque qemu_plugin_insn handle for an instruction
 * @op: the type of qemu_plugin_op (e.g. ADD_U64)
 * @entry: entry to run op
 * @imm: the op data (e.g. 1)
 *
 * Insert an inline op to every time an instruction executes.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(
    struct qemu_plugin_insn *insn,
    enum qemu_plugin_op op,
    qemu_plugin_u64 entry,
    uint64_t imm);

/**
 * qemu_plugin_tb_n_insns() - query helper for number of insns in TB
 * @tb: opaque handle to TB passed to callback
 *
 * Returns: number of instructions in this block
 */
QEMU_PLUGIN_API
size_t qemu_plugin_tb_n_insns(const struct qemu_plugin_tb *tb);

/*
 * PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and
 * host load change nothing on the correct path"
 */
/**
 * qemu_plugin_tb_n_insns_uncut() - the instructions a TB has where the size
 * of its host code does not shorten it
 * @tb: opaque handle to TB passed to callback
 *
 * A block whose host code is too long is translated again with half as many
 * instructions, and its rest is a block of its own.  How long the host code
 * is depends on the callbacks the plugins register, so a plugin that counts
 * instructions at block entries counts in other steps than one that
 * registers less.
 *
 * Returns: the number of instructions of the first translation attempted
 * for this block, which is qemu_plugin_tb_n_insns() where that attempt is
 * the block
 */
QEMU_PLUGIN_API
size_t qemu_plugin_tb_n_insns_uncut(const struct qemu_plugin_tb *tb);

/*
 * PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run
 * (both freezes), reported in the stats sidecar beside run and close time"
 */
/**
 * qemu_plugin_time_shift_ns() - how long plugin work has held the guest's
 * clock still
 *
 * The guest's clock stands still while a plugin's callbacks and speculative
 * sessions run, so a guest reads less time than its host has spent.
 *
 * Returns: the sum so far, in nanoseconds, of every interval over which
 * plugin work held still a clock the machine would otherwise have had
 * running; 0 where the guest's time is a count of its instructions, and in
 * user mode, where the guest has no clock of the emulator's to hold
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_time_shift_ns(void);

/**
 * qemu_plugin_tb_vaddr() - query helper for vaddr of TB start
 * @tb: opaque handle to TB passed to callback
 *
 * Returns: virtual address of block start
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_tb_vaddr(const struct qemu_plugin_tb *tb);

/**
 * qemu_plugin_tb_get_insn() - retrieve handle for instruction
 * @tb: opaque handle to TB passed to callback
 * @idx: instruction number, 0 indexed
 *
 * The returned handle can be used in follow up helper queries as well
 * as when instrumenting an instruction. It is only valid for the
 * lifetime of the callback.
 *
 * Returns: opaque handle to instruction
 */
QEMU_PLUGIN_API
struct qemu_plugin_insn *
qemu_plugin_tb_get_insn(const struct qemu_plugin_tb *tb, size_t idx);

/**
 * qemu_plugin_insn_data() - copy instruction data
 * @insn: opaque instruction handle from qemu_plugin_tb_get_insn()
 * @dest: destination into which data is copied
 * @len: length of dest
 *
 * Returns the number of bytes copied, minimum of @len and insn size.
 */
QEMU_PLUGIN_API
size_t qemu_plugin_insn_data(const struct qemu_plugin_insn *insn,
                             void *dest, size_t len);

/**
 * qemu_plugin_insn_size() - return size of instruction
 * @insn: opaque instruction handle from qemu_plugin_tb_get_insn()
 *
 * Returns: size of instruction in bytes
 */
QEMU_PLUGIN_API
size_t qemu_plugin_insn_size(const struct qemu_plugin_insn *insn);

/**
 * qemu_plugin_insn_vaddr() - return vaddr of instruction
 * @insn: opaque instruction handle from qemu_plugin_tb_get_insn()
 *
 * Returns: virtual address of instruction
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_insn_vaddr(const struct qemu_plugin_insn *insn);

/**
 * qemu_plugin_insn_haddr() - return hardware addr of instruction
 * @insn: opaque instruction handle from qemu_plugin_tb_get_insn()
 *
 * Returns: hardware (physical) target address of instruction
 */
QEMU_PLUGIN_API
void *qemu_plugin_insn_haddr(const struct qemu_plugin_insn *insn);

/**
 * typedef qemu_plugin_meminfo_t - opaque memory transaction handle
 *
 * This can be further queried using the qemu_plugin_mem_* query
 * functions.
 */
typedef uint32_t qemu_plugin_meminfo_t;
/** struct qemu_plugin_hwaddr - opaque hw address handle */
struct qemu_plugin_hwaddr;

/**
 * qemu_plugin_mem_size_shift() - get size of access
 * @info: opaque memory transaction handle
 *
 * Returns: size of access in ^2 (0=byte, 1=16bit, 2=32bit etc...)
 */
QEMU_PLUGIN_API
unsigned int qemu_plugin_mem_size_shift(qemu_plugin_meminfo_t info);

/*
 * PLAN 02 §1.2: "One access per architectural access, with its true
 * address and size"
 */
/**
 * qemu_plugin_mem_size() - get size of access in bytes
 * @info: opaque memory transaction handle
 *
 * An access the architecture makes whole and the emulator in pieces (a
 * 32-byte vector operand, an 80-bit value, a state area) is reported
 * once, with a size qemu_plugin_mem_size_shift() cannot say.  This is the
 * size of any access: 0 for an operation by address.
 *
 * Returns: size of access in bytes
 */
QEMU_PLUGIN_API
uint32_t qemu_plugin_mem_size(qemu_plugin_meminfo_t info);

/*
 * PLAN 04 §2.8: "upstream, extended: the value up to 64 bytes, `size = 0`
 * for an address-only operation"
 */
/**
 * qemu_plugin_mem_get_bytes() - the datum of an access reported whole
 * @info: opaque memory transaction handle
 * @buf: where to write it, QEMU_PLUGIN_VALUE_MAX bytes
 *
 * An access the architecture makes whole and the emulator in pieces has
 * no qemu_plugin_mem_value: its bytes are read back from guest memory
 * for the callback that asks, where memory still holds them and they are
 * at most QEMU_PLUGIN_VALUE_MAX.
 *
 * Returns: the number of bytes written to @buf, the size of the access;
 * 0 where it has no value; -1 for every other access, whose value is
 * the one qemu_plugin_mem_get_value() returns.
 */
QEMU_PLUGIN_API
int qemu_plugin_mem_get_bytes(qemu_plugin_meminfo_t info, uint8_t *buf);
/**
 * qemu_plugin_mem_is_sign_extended() - was the access sign extended
 * @info: opaque memory transaction handle
 *
 * Returns: true if it was, otherwise false
 */
QEMU_PLUGIN_API
bool qemu_plugin_mem_is_sign_extended(qemu_plugin_meminfo_t info);
/**
 * qemu_plugin_mem_is_big_endian() - was the access big endian
 * @info: opaque memory transaction handle
 *
 * Returns: true if it was, otherwise false
 */
QEMU_PLUGIN_API
bool qemu_plugin_mem_is_big_endian(qemu_plugin_meminfo_t info);
/**
 * qemu_plugin_mem_is_store() - was the access a store
 * @info: opaque memory transaction handle
 *
 * Returns: true if it was, otherwise false
 */
QEMU_PLUGIN_API
bool qemu_plugin_mem_is_store(qemu_plugin_meminfo_t info);

/*
 * PLAN 04 §2.8: "upstream, extended: the value up to 64 bytes, `size = 0`
 * for an address-only operation"
 */
/**
 * qemu_plugin_mem_is_address_only() - did the operation move no datum
 * @info: opaque memory transaction handle
 *
 * An operation by address (a prefetch, a cache or TLB maintenance
 * operation) reports the address it names and transfers nothing: its size
 * is 0, whatever qemu_plugin_mem_size_shift() says, and it has no value.
 *
 * Returns: true if it did, otherwise false
 */
QEMU_PLUGIN_API
bool qemu_plugin_mem_is_address_only(qemu_plugin_meminfo_t info);

/**
 * qemu_plugin_mem_get_value() - return last value loaded/stored
 * @info: opaque memory transaction handle
 *
 * Returns: memory value
 */
QEMU_PLUGIN_API
qemu_plugin_mem_value qemu_plugin_mem_get_value(qemu_plugin_meminfo_t info);

/**
 * qemu_plugin_get_hwaddr() - return handle for memory operation
 * @info: opaque memory info structure
 * @vaddr: the virtual address of the memory operation
 *
 * For system emulation returns a qemu_plugin_hwaddr handle to query
 * details about the actual physical address backing the virtual
 * address. For linux-user guests it just returns NULL.
 *
 * This handle is *only* valid for the duration of the callback. Any
 * information about the handle should be recovered before the
 * callback returns.
 */
QEMU_PLUGIN_API
struct qemu_plugin_hwaddr *qemu_plugin_get_hwaddr(qemu_plugin_meminfo_t info,
                                                  uint64_t vaddr);

/*
 * The following additional queries can be run on the hwaddr structure to
 * return information about it - namely whether it is for an IO access and the
 * physical address associated with the access.
 */

/**
 * qemu_plugin_hwaddr_is_io() - query whether memory operation is IO
 * @haddr: address handle from qemu_plugin_get_hwaddr()
 *
 * Returns true if the handle's memory operation is to memory-mapped IO, or
 * false if it is to RAM
 */
QEMU_PLUGIN_API
bool qemu_plugin_hwaddr_is_io(const struct qemu_plugin_hwaddr *haddr);

/**
 * qemu_plugin_hwaddr_phys_addr() - query physical address for memory operation
 * @haddr: address handle from qemu_plugin_get_hwaddr()
 *
 * Returns the physical address associated with the memory operation
 *
 * Note that the returned physical address may not be unique if you are dealing
 * with multiple address spaces.
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_hwaddr_phys_addr(const struct qemu_plugin_hwaddr *haddr);

/*
 * Returns a string representing the device. The string is valid for
 * the lifetime of the plugin.
 */
QEMU_PLUGIN_API
const char *qemu_plugin_hwaddr_device_name(const struct qemu_plugin_hwaddr *h);

/**
 * typedef qemu_plugin_vcpu_mem_cb_t - memory callback function type
 * @vcpu_index: the executing vCPU
 * @info: an opaque handle for further queries about the memory
 * @vaddr: the virtual address of the transaction
 * @userdata: any user data attached to the callback
 */
typedef void (*qemu_plugin_vcpu_mem_cb_t) (unsigned int vcpu_index,
                                           qemu_plugin_meminfo_t info,
                                           uint64_t vaddr,
                                           void *userdata);

/**
 * qemu_plugin_register_vcpu_mem_cb() - register memory access callback
 * @insn: handle for instruction to instrument
 * @cb: callback of type qemu_plugin_vcpu_mem_cb_t
 * @flags: (currently unused) callback flags
 * @rw: monitor reads, writes or both
 * @userdata: opaque pointer for userdata
 *
 * This registers a full callback for every memory access generated by
 * an instruction. If the instruction doesn't access memory no
 * callback will be made.
 *
 * The callback reports the vCPU the access took place on, the virtual
 * address of the access and a handle for further queries. The user
 * can attach some userdata to the callback for additional purposes.
 *
 * Other execution threads will continue to execute during the
 * callback so the plugin is responsible for ensuring it doesn't get
 * confused by making appropriate use of locking if required.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_mem_cb(struct qemu_plugin_insn *insn,
                                      qemu_plugin_vcpu_mem_cb_t cb,
                                      enum qemu_plugin_cb_flags flags,
                                      enum qemu_plugin_mem_rw rw,
                                      void *userdata);

/**
 * qemu_plugin_register_vcpu_mem_inline_per_vcpu() - inline op for mem access
 * @insn: handle for instruction to instrument
 * @rw: apply to reads, writes or both
 * @op: the op, of type qemu_plugin_op
 * @entry: entry to run op
 * @imm: immediate data for @op
 *
 * This registers a inline op every memory access generated by the
 * instruction.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_mem_inline_per_vcpu(
    struct qemu_plugin_insn *insn,
    enum qemu_plugin_mem_rw rw,
    enum qemu_plugin_op op,
    qemu_plugin_u64 entry,
    uint64_t imm);

/**
 * qemu_plugin_request_time_control() - request the ability to control time
 *
 * This grants the plugin the ability to control system time. Only one
 * plugin can control time so if multiple plugins request the ability
 * all but the first will fail.
 *
 * Returns an opaque handle or NULL if fails
 */
QEMU_PLUGIN_API
const void *qemu_plugin_request_time_control(void);

/**
 * qemu_plugin_update_ns() - update system emulation time
 * @handle: opaque handle returned by qemu_plugin_request_time_control()
 * @time: time in nanoseconds
 *
 * This allows an appropriately authorised plugin (i.e. holding the
 * time control handle) to move system time forward to @time. For
 * user-mode emulation the time is not changed by this as all reported
 * time comes from the host kernel.
 *
 * Start time is 0.
 */
QEMU_PLUGIN_API
void qemu_plugin_update_ns(const void *handle, int64_t time);

typedef void
(*qemu_plugin_vcpu_syscall_cb_t)(qemu_plugin_id_t id, unsigned int vcpu_index,
                                 int64_t num, uint64_t a1, uint64_t a2,
                                 uint64_t a3, uint64_t a4, uint64_t a5,
                                 uint64_t a6, uint64_t a7, uint64_t a8);

QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_syscall_cb(qemu_plugin_id_t id,
                                          qemu_plugin_vcpu_syscall_cb_t cb);

typedef void
(*qemu_plugin_vcpu_syscall_ret_cb_t)(qemu_plugin_id_t id, unsigned int vcpu_idx,
                                     int64_t num, int64_t ret);

QEMU_PLUGIN_API
void
qemu_plugin_register_vcpu_syscall_ret_cb(qemu_plugin_id_t id,
                                         qemu_plugin_vcpu_syscall_ret_cb_t cb);


/**
 * qemu_plugin_insn_disas() - return disassembly string for instruction
 * @insn: instruction reference
 *
 * Returns an allocated string containing the disassembly
 */

QEMU_PLUGIN_API
char *qemu_plugin_insn_disas(const struct qemu_plugin_insn *insn);

/**
 * qemu_plugin_insn_symbol() - best effort symbol lookup
 * @insn: instruction reference
 *
 * Return a static string referring to the symbol. This is dependent
 * on the binary QEMU is running having provided a symbol table.
 */
QEMU_PLUGIN_API
const char *qemu_plugin_insn_symbol(const struct qemu_plugin_insn *insn);

/**
 * qemu_plugin_vcpu_for_each() - iterate over the existing vCPU
 * @id: plugin ID
 * @cb: callback function
 *
 * The @cb function is called once for each existing vCPU.
 *
 * See also: qemu_plugin_register_vcpu_init_cb()
 */
QEMU_PLUGIN_API
void qemu_plugin_vcpu_for_each(qemu_plugin_id_t id,
                               qemu_plugin_vcpu_simple_cb_t cb);

QEMU_PLUGIN_API
void qemu_plugin_register_flush_cb(qemu_plugin_id_t id,
                                   qemu_plugin_simple_cb_t cb);

/**
 * qemu_plugin_register_atexit_cb() - register exit callback
 * @id: plugin ID
 * @cb: callback
 * @userdata: user data for callback
 *
 * The @cb function is called once execution has finished. Plugins
 * should be able to free all their resources at this point much like
 * after a reset/uninstall callback is called.
 *
 * In user-mode it is possible a few un-instrumented instructions from
 * child threads may run before the host kernel reaps the threads.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_atexit_cb(qemu_plugin_id_t id,
                                    qemu_plugin_udata_cb_t cb, void *userdata);

/* returns how many vcpus were started at this point */
QEMU_PLUGIN_API
int qemu_plugin_num_vcpus(void);

/**
 * qemu_plugin_outs() - output string via QEMU's logging system
 * @string: a string
 */
QEMU_PLUGIN_API
void qemu_plugin_outs(const char *string);

/**
 * qemu_plugin_bool_parse() - parses a boolean argument in the form of
 * "<argname>=[on|yes|true|off|no|false]"
 *
 * @name: argument name, the part before the equals sign
 * @val: argument value, what's after the equals sign
 * @ret: output return value
 *
 * returns true if the combination @name=@val parses correctly to a boolean
 * argument, and false otherwise
 */
QEMU_PLUGIN_API
bool qemu_plugin_bool_parse(const char *name, const char *val, bool *ret);

/**
 * qemu_plugin_path_to_binary() - path to binary file being executed
 *
 * Return a string representing the path to the binary. For user-mode
 * this is the main executable. For system emulation we currently
 * return NULL. The user should g_free() the string once no longer
 * needed.
 */
QEMU_PLUGIN_API
const char *qemu_plugin_path_to_binary(void);

/**
 * qemu_plugin_start_code() - returns start of text segment
 *
 * Returns the nominal start address of the main text segment in
 * user-mode. Currently returns 0 for system emulation.
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_start_code(void);

/**
 * qemu_plugin_end_code() - returns end of text segment
 *
 * Returns the nominal end address of the main text segment in
 * user-mode. Currently returns 0 for system emulation.
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_end_code(void);

/**
 * qemu_plugin_entry_code() - returns start address for module
 *
 * Returns the nominal entry address of the main text segment in
 * user-mode. Currently returns 0 for system emulation.
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_entry_code(void);

/** struct qemu_plugin_register - Opaque handle for register access */
struct qemu_plugin_register;

/*
 * PLAN 04 §2.4: "enumerate and read the declared regfile (P1's
 * `insn_facts_regfile_role` table) — one register"
 * A descriptor names its register as a decode statement does, by role and
 * by the target's number within the role (a RegRef's), and gives its width.
 */
/**
 * typedef qemu_plugin_reg_descriptor - register descriptions
 *
 * @handle: opaque handle for retrieving value with qemu_plugin_read_register
 * @name: register name
 * @feature: optional feature descriptor, can be NULL
 * @role: the register's architectural role, a RegRole
 * @arch_id: the target's own number for it within the role
 * @width: bytes of the whole register, as the vCPU's CPU has it at the call
 */
typedef struct {
    struct qemu_plugin_register *handle;
    const char *name;
    const char *feature;
    uint8_t role;
    uint16_t arch_id;
    uint16_t width;
} qemu_plugin_reg_descriptor;

/**
 * qemu_plugin_get_registers() - return register list for current vCPU
 *
 * Returns a potentially empty GArray of qemu_plugin_reg_descriptor.
 * Caller frees the array (but not the const strings).
 *
 * Should be used from a qemu_plugin_register_vcpu_init_cb() callback
 * after the vCPU is initialised, i.e. in the vCPU context.
 */
QEMU_PLUGIN_API
GArray *qemu_plugin_get_registers(void);

/**
 * qemu_plugin_read_memory_vaddr() - read from memory using a virtual address
 *
 * @addr: A virtual address to read from
 * @data: A byte array to store data into
 * @len: The number of bytes to read, starting from @addr
 *
 * @len bytes of data is read starting at @addr and stored into @data. If @data
 * is not large enough to hold @len bytes, it will be expanded to the necessary
 * size, reallocating if necessary. @len must be greater than 0.
 *
 * This function does not ensure writes are flushed prior to reading, so
 * callers should take care when calling this function in plugin callbacks to
 * avoid attempting to read data which may not yet be written and should use
 * the memory callback API instead.
 *
 * Returns true on success and false on failure.
 */
QEMU_PLUGIN_API
bool qemu_plugin_read_memory_vaddr(uint64_t addr,
                                   GByteArray *data, size_t len);

/**
 * qemu_plugin_read_register() - read register for current vCPU
 *
 * @handle: a @qemu_plugin_reg_handle handle
 * @buf: A GByteArray for the data owned by the plugin
 *
 * This function is only available in a context that register read access is
 * explicitly requested via the QEMU_PLUGIN_CB_R_REGS flag.
 *
 * Returns the size of the read register. The content of @buf is in target byte
 * order. On failure returns -1.
 */
QEMU_PLUGIN_API
int qemu_plugin_read_register(struct qemu_plugin_register *handle,
                              GByteArray *buf);

/**
 * qemu_plugin_scoreboard_new() - alloc a new scoreboard
 *
 * @element_size: size (in bytes) for one entry
 *
 * Returns a pointer to a new scoreboard. It must be freed using
 * qemu_plugin_scoreboard_free.
 */
QEMU_PLUGIN_API
struct qemu_plugin_scoreboard *qemu_plugin_scoreboard_new(size_t element_size);

/**
 * qemu_plugin_scoreboard_free() - free a scoreboard
 * @score: scoreboard to free
 */
QEMU_PLUGIN_API
void qemu_plugin_scoreboard_free(struct qemu_plugin_scoreboard *score);

/**
 * qemu_plugin_scoreboard_find() - get pointer to an entry of a scoreboard
 * @score: scoreboard to query
 * @vcpu_index: entry index
 *
 * Returns address of entry of a scoreboard matching a given vcpu_index. This
 * address can be modified later if scoreboard is resized.
 */
QEMU_PLUGIN_API
void *qemu_plugin_scoreboard_find(struct qemu_plugin_scoreboard *score,
                                  unsigned int vcpu_index);

/* Macros to define a qemu_plugin_u64 */
#define qemu_plugin_scoreboard_u64(score) \
    (qemu_plugin_u64) {score, 0}
#define qemu_plugin_scoreboard_u64_in_struct(score, type, member) \
    (qemu_plugin_u64) {score, offsetof(type, member)}

/**
 * qemu_plugin_u64_add() - add a value to a qemu_plugin_u64 for a given vcpu
 * @entry: entry to query
 * @vcpu_index: entry index
 * @added: value to add
 */
QEMU_PLUGIN_API
void qemu_plugin_u64_add(qemu_plugin_u64 entry, unsigned int vcpu_index,
                         uint64_t added);

/**
 * qemu_plugin_u64_get() - get value of a qemu_plugin_u64 for a given vcpu
 * @entry: entry to query
 * @vcpu_index: entry index
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_u64_get(qemu_plugin_u64 entry, unsigned int vcpu_index);

/**
 * qemu_plugin_u64_set() - set value of a qemu_plugin_u64 for a given vcpu
 * @entry: entry to query
 * @vcpu_index: entry index
 * @val: new value
 */
QEMU_PLUGIN_API
void qemu_plugin_u64_set(qemu_plugin_u64 entry, unsigned int vcpu_index,
                         uint64_t val);

/**
 * qemu_plugin_u64_sum() - return sum of all vcpu entries in a scoreboard
 * @entry: entry to sum
 */
QEMU_PLUGIN_API
uint64_t qemu_plugin_u64_sum(qemu_plugin_u64 entry);

/*
 * PLAN 04 §2.8: "Every `qemu_plugin_*` entry point the plugin calls,
 * upstream's or new. Nothing else crosses the boundary."
 * PLAN 03 §0: "No interface mentions a translation block, a TLB, a cflag
 * or a host address; it answers in the architecture's terms."
 *
 * ChampSim Tracer instrument interface
 *
 * SKELETON: declarations only.  Each part (P1..P8) fills in the functions
 * behind its own block and adds nothing to this section.
 */

/* Widest value the interface carries, in bytes (01 §3.10: 512 bits). */
#define QEMU_PLUGIN_VALUE_MAX 64

/*
 * PLAN 03 §1: "Kind = { NONE, DIRECT, INDIRECT, SYSCALL, ERET, SELFLOOP }"
 * Every kind but KIND_NONE ends a block (02 §2).
 */
typedef enum Kind {
    KIND_NONE,
    KIND_DIRECT,
    KIND_INDIRECT,
    KIND_SYSCALL,
    KIND_ERET,
    KIND_SELFLOOP,
} Kind;

/* A bitset: the three flags of 02 §2 combine freely with a Kind. */
typedef enum Flags {
    FLAG_CONDITIONAL = 1 << 0,
    FLAG_CALL        = 1 << 1,
    FLAG_RETURN      = 1 << 2,
} Flags;

/*
 * The architectural role a decode rule gives a register.  The plugin maps
 * (role, arch_id) to a generic register id; nothing here is a generic id.
 * PLAN 03 §P1: "GPR, FPR, VEC, PRED, FLAGS, FPCTRL, VECCTRL, THREADPTR,
 * SP, PC, LR, SYS"
 */
typedef enum RegRole {
    REG_ROLE_GPR,
    REG_ROLE_FPR,
    REG_ROLE_VEC,
    REG_ROLE_PRED,
    REG_ROLE_FLAGS,
    REG_ROLE_FPCTRL,
    REG_ROLE_VECCTRL,
    REG_ROLE_THREADPTR,
    REG_ROLE_SP,
    REG_ROLE_PC,
    REG_ROLE_LR,
    REG_ROLE_SYS,
} RegRole;

/*
 * One architectural register an instruction may read or may write.
 * PLAN 02a §1: "a narrow write names the whole register with its extent."
 */
typedef struct RegRef {
    uint16_t arch_id;   /* the target's own number within the role */
    uint8_t role;       /* RegRole */
    uint16_t width;     /* bytes of the whole register, as declared */
    uint16_t extent;    /* bytes of it this access covers; <= width */
} RegRef;

typedef enum AccessDir {
    ACCESS_LOAD,
    ACCESS_STORE,
} AccessDir;

/*
 * One memory access, as it happens.
 * PLAN 03 §P2: "An address-only operation (prefetch, cache or TLB
 * maintenance by address) fires one memory callback with `size = 0` and
 * the synthesized address."
 */
typedef struct Access {
    uint8_t dir;            /* AccessDir */
    bool absent;            /* a read the session did not make (02 §6.3) */
    bool has_phys_page;
    uint8_t value_len;      /* 0: no value (address and size still stand) */
    uint32_t size;          /* bytes; 0 for an address-only operation */
    uint64_t addr;
    uint64_t phys_page;
    uint8_t value[QEMU_PLUGIN_VALUE_MAX];
} Access;

/*
 * PLAN 04 §2.4: "returning user-mode constants where the hook is absent
 * (`priv = PRIV_USER`, `paging = true`,"
 */
typedef unsigned int PRIV;
#define PRIV_USER 0

/*
 * P1 -- decode statements (03 P1, 04 §2.1)
 *
 * PLAN 03 §P1: "Each fact has one home: a self-loop is `kind == SELFLOOP`;
 * an undefined encoding is `word == UNDEFINED`; the slot instruction is
 * the one with `delay_slot`."
 */

/* The word of bytes that decode to nothing; compare with strcmp(). */
#define QEMU_PLUGIN_WORD_UNDEFINED "undefined"

/*
 * The dependency map.  Every mask is @limbs 64-bit limbs, least
 * significant first.
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
typedef struct InsnDep {
    uint8_t limbs;
    const uint64_t *dst_dep;         /* n_dst masks */
    const uint64_t *store_data_dep;  /* n_stores masks */
    const uint64_t *load_addr_dep;   /* n_loads masks */
    const uint64_t *store_addr_dep;  /* n_stores masks */
} InsnDep;

/*
 * Vector geometry.  An operand index counts src[] first, then dst[], then
 * the registers stated once more as memory fills them: a register memory
 * fills otherwise than lane for lane from its lowest active lane (only some
 * of the lanes written, or one element for several lanes) has an operand of
 * its own there, which its load positions name, and whose lane count is the
 * lanes memory holds for it.  Registers an execution fills or drains one
 * after another, how many of them being the execution's to say, have theirs
 * there with the first of them last, and their positions name that one: an
 * access whose operand has no lane left moves the next lanes of the operand
 * before it.  A position that names no operand moves no vector lanes.  Lane
 * masks are not here: they are computed per execution (02 §1.3).
 */
typedef struct InsnVec {
    uint8_t elem_width;                 /* bytes per element */
    bool lane_parallel;
    uint16_t n_operands;                /* the length of lanes_per_operand */
    const uint8_t *lanes_per_operand;
    const uint16_t *pos_operand;        /* n_loads then n_stores indices */
} InsnVec;

/* What a decode rule states about one instruction; static per execution. */
typedef struct InsnFacts {
    uint64_t pc;
    uint8_t len;
    const uint8_t *bytes;
    const char *word;           /* the generic word the decode rule names */
    uint8_t kind;               /* Kind */
    uint8_t flags;              /* Flags */
    bool delay_slot;
    /*
     * The instruction's delay slot follows it: its block ends with the slot.
     * PLAN 04 §2.1: "every branch and jump except the compact (R6) forms"
     */
    bool slot_follows;
    bool has_static_target;     /* KIND_DIRECT only */
    bool has_imm;
    uint64_t static_target;
    int64_t imm;
    uint16_t n_src;
    uint16_t n_dst;
    const RegRef *src;          /* the architecture's full read set */
    const RegRef *dst;          /* the architecture's full write set */
    uint16_t n_loads;           /* positions: the most it may perform */
    uint16_t n_stores;
    InsnDep dep;
    const InsnVec *vec;         /* NULL: not a vector instruction */
} InsnFacts;

/* Valid during the translation callback only. */
QEMU_PLUGIN_API
const InsnFacts *qemu_plugin_insn_facts(const struct qemu_plugin_insn *insn);

/*
 * P2 -- execution delivery (03 P2, 04 §2.2)
 *
 * PLAN 02a §2: "available at the instruction's completion and not later"
 *
 * The memory callback has no entry point here: it is registered through
 * qemu_plugin_register_vcpu_mem_cb(), and the plugin fills an Access from
 * what that callback delivers.
 * PLAN 04 §2.2: "Upstream's `qemu_plugin_register_vcpu_mem_cb` emission"
 * PLAN 04 §2.8: "upstream, extended: the value up to 64 bytes, `size = 0`
 * for an address-only operation"
 */
typedef enum RaiseKind {
    RAISE_REEXEC,
    RAISE_TRAP,
    RAISE_IFETCH,
} RaiseKind;

/*
 * The dynamic facts of one execution of one instruction.  The (template,
 * index) key of 03 P2 is the callback's userdata.
 * PLAN 03 §P2: "in user mode a SYSCALL's target is NONE: the OS is outside"
 */
typedef struct InsnExec {
    bool raised;                /* the instruction did not retire */
    uint8_t raise_kind;         /* RaiseKind, when @raised */
    bool has_attempt;           /* @attempt: the access that raised */
    bool has_outcome;           /* kind != KIND_NONE: where control went */
    bool taken;
    bool has_target;            /* false: KIND_SYSCALL in user mode */
    bool has_vector;            /* an unfired conditional trap's handler */
    bool has_iteration;         /* KIND_SELFLOOP */
    uint64_t target;
    uint64_t vector;
    uint64_t iteration;         /* 1 for the first iteration */
    Access attempt;
    /* n_dst values after the instruction; length 0 is "not observable" */
    const uint8_t (*dst_values)[QEMU_PLUGIN_VALUE_MAX];
    const uint8_t *dst_value_len;
    const uint64_t *absent;     /* bitset over dst; NULL: none (02 §6.3) */
    const uint64_t *lanes;      /* active-lane mask per operand, or NULL */
    /*
     * A system call the host serviced: every declared register whose value
     * the call changed and that is no stated destination; those have their
     * values above.
     * PLAN 03 §P2: "host has completed the call; its `dst_values` are the
     * registers the host changed."
     */
    uint16_t n_changed;
    const RegRef *changed;
    const uint8_t (*changed_values)[QEMU_PLUGIN_VALUE_MAX];
} InsnExec;

typedef void (*qemu_plugin_after_insn_cb_t)(unsigned int vcpu_index,
                                            const InsnExec *exec,
                                            void *userdata);

/*
 * PLAN 03 §P2: "fired after every instruction including a block's last"
 */
QEMU_PLUGIN_API
void qemu_plugin_register_after_insn_cb(struct qemu_plugin_insn *insn,
                                        qemu_plugin_after_insn_cb_t cb,
                                        void *userdata);

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * Which of a vCPU's instructions have their `after` delivered is the
 * plugin's to say, vCPU by vCPU: every one (the default), or those alone
 * that it has something to do for.  At any level an instruction is delivered
 * that follows an event not yet drained, or raises, or is marked ALWAYS.
 * PLAN 03 §P3: "drains at the start of every `after` callback, so each event
 * is applied before the facts of the"
 */
enum qemu_plugin_after_level {
    QEMU_PLUGIN_AFTER_ALL,
    QEMU_PLUGIN_AFTER_WATCHED,  /* and an instruction marked WATCH */
    QEMU_PLUGIN_AFTER_EVENTS,
};

/* WATCH: with the delay slot that follows it, where one does. */

enum qemu_plugin_after_mark {
    QEMU_PLUGIN_AFTER_UNMARKED,
    QEMU_PLUGIN_AFTER_WATCH,
    QEMU_PLUGIN_AFTER_ALWAYS,
};

/*
 * As qemu_plugin_register_vcpu_tb_exec_cb(), for a block-entry callback
 * that goes with the deliveries: it runs at a translation block's entry
 * where the vCPU's next instruction is delivered whatever it is (the level
 * is ALL, or a delivery is owed: an event waits to be drained), and nowhere
 * else, so an event is drained before the block it precedes begins.
 * PLAN 03 §P3: "so each event is applied before the facts of the"
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_tb_exec_owed_cb(struct qemu_plugin_tb *tb,
                                               qemu_plugin_vcpu_udata_cb_t cb,
                                               enum qemu_plugin_cb_flags flags,
                                               void *userdata);

/* Marks an instruction whose `after` callback is registered. */
QEMU_PLUGIN_API
void qemu_plugin_after_insn_mark(struct qemu_plugin_insn *insn,
                                 enum qemu_plugin_after_mark mark);

/* The level of the calling vCPU, from its next instruction to end. */
QEMU_PLUGIN_API
void qemu_plugin_after_set_level(unsigned int vcpu_index,
                                 enum qemu_plugin_after_level level);

/*
 * What the instructions not delivered did to a vCPU's place in its block,
 * since the last delivery or the last call: @n of them retired in the block
 * the vCPU is in, which began at @block_pc where one was @entered since (a
 * block begins where the instruction that ended the one before it went) and
 * is otherwise the block the vCPU was in; @branch is the udata of the last
 * of them where its delay slot follows it.  No event lies among them: the
 * instruction that follows one is delivered.
 * PLAN 02 §0: "its extent follows from its bytes, it is never minted at
 * another length, and it is keyed solely by its start PC"
 */
typedef struct AfterSkipped {
    uint64_t block_pc;
    void *branch;
    uint32_t n;
    bool entered;
} AfterSkipped;

/* Takes the calling vCPU's; false where none was skipped. */
QEMU_PLUGIN_API
bool qemu_plugin_after_skipped(unsigned int vcpu_index, AfterSkipped *skipped);

/*
 * P3 -- event queue (03 P3, 04 §2.3)
 *
 * PLAN 03 §P3: "The queue never drops. The plugin drains at the start of
 * every `after` callback"
 */
typedef enum EventType {
    EVENT_EXC_ENTER,
    EVENT_EXC_RETURN,
    EVENT_INT_ENTER,
    EVENT_AS_CHANGE,
    EVENT_THREAD_CREATE,
    EVENT_THREAD_EXIT,
    EVENT_EXEC,
    EVENT_SIGNAL,
    EVENT_SIGRETURN,
} EventType;

/*
 * PLAN 03 §P3: "in force AFTER the event; the plugin holds the before"
 */
typedef struct EventStamp {
    unsigned int vcpu;
    PRIV priv;
    uint64_t root;
} EventStamp;

typedef struct Event {
    uint8_t type;               /* EventType */
    uint8_t exc_kind;           /* EXC_ENTER: RAISE_REEXEC or RAISE_TRAP */
    bool has_user_sp;           /* an endpoint at user privilege */
    EventStamp stamp;
    /* resume_pc, target_pc or departure_pc, by @type */
    uint64_t pc;
    uint64_t user_sp;
    /* AS_CHANGE: new_root; THREAD_*: thread_handle */
    uint64_t value;
    /*
     * PLAN 02 §9.4: "wherever its registers change with no instruction to
     * show it (§3.4, §4)"
     * SIGNAL, SIGRETURN: every register the OS changed, with its value;
     * EXC_ENTER, INT_ENTER: every register the delivery changed
     */
    uint16_t n_changed;
    const RegRef *changed;
    const uint8_t (*changed_values)[QEMU_PLUGIN_VALUE_MAX];
    /*
     * PLAN 02 §4: "every register that differs from the departure state is
     * recorded as a register-file update"
     * PLAN 02 §5.3: "A thread first seen at a return to user with no
     * matching entry (exec, clone, a reused stack) is recorded with its full
     * register file."
     * Every declared register at the event's instant, in the order declared:
     * EXC_ENTER and INT_ENTER the state departed, EXC_RETURN the state
     * returned to, THREAD_CREATE the state the new thread starts in.  The
     * plugin applies an event at the callback after it, when an instruction
     * may already have run, so the file of the instant travels with it.
     */
    uint16_t n_regs;
    const RegRef *regs;
    const uint8_t (*reg_values)[QEMU_PLUGIN_VALUE_MAX];
} Event;

QEMU_PLUGIN_API
void qemu_plugin_cpu_events_set(unsigned int vcpu_index, bool on);

/* In order, every event since the last drain; valid until the next push. */
QEMU_PLUGIN_API
const Event *qemu_plugin_drain_cpu_events(unsigned int vcpu_index,
                                          size_t *n);

/*
 * PLAN 03 §P3: "The queue never drops. The plugin drains at the start of
 * every `after` callback"
 * @cb is called on a vCPU's own thread, outside a session, where the fetch
 * of an exception's or interrupt's handler has raised in turn: the
 * delivery is the last event queued, no instruction has run since it, and
 * no `after` or block entry is coming at which it would be drained.  The
 * vCPU's registers are as that delivery left them.  A plugin that queues
 * events on drains them there.
 */
QEMU_PLUGIN_API
void qemu_plugin_register_vcpu_events_waiting_cb(
    qemu_plugin_id_t id, qemu_plugin_vcpu_simple_cb_t cb);

/*
 * P4 -- state view (03 P4, 04 §2.4)
 *
 * PLAN 03 §P4: "`fetchable` is decided from the real mappings at `PRIV`
 * (U/S permission, execute permission, the page's backing being RAM or
 * ROM); never from a TLB or from QEMU's translation cache."
 */

/*
 * Every function of the state view answers for the vCPU it names and is
 * called on that vCPU's own thread.
 * PLAN 02a §4: "On request, for the executing vCPU: the privilege level;
 * the address-space root (and that it is"
 */

/* Page permissions reported by qemu_plugin_walk_mappings(). */
#define QEMU_PLUGIN_PERM_R (1 << 0)
#define QEMU_PLUGIN_PERM_W (1 << 1)
#define QEMU_PLUGIN_PERM_X (1 << 2)
#define QEMU_PLUGIN_PERM_U (1 << 3)

typedef void (*qemu_plugin_mapping_cb_t)(uint64_t vaddr, uint64_t size,
                                         unsigned int perms,
                                         bool has_ppage, uint64_t ppage,
                                         void *userdata);

QEMU_PLUGIN_API
PRIV qemu_plugin_priv_level(unsigned int vcpu_index);

/*
 * False: the core has no programmed root.  @reason is then NULL where the
 * guest has not programmed it yet, and names why where the core has no root
 * register at all.
 * PLAN 04 §2.4: "with `programmed = false` and a static reason), which T7
 * refuses (02 §5.4)."
 */
QEMU_PLUGIN_API
bool qemu_plugin_addr_space_root(unsigned int vcpu_index, uint64_t *root,
                                 const char **reason);

QEMU_PLUGIN_API
bool qemu_plugin_paging_enabled(unsigned int vcpu_index);

QEMU_PLUGIN_API
bool qemu_plugin_fetchable(unsigned int vcpu_index, uint64_t vaddr,
                           PRIV priv);

QEMU_PLUGIN_API
bool qemu_plugin_vaddr_is_kernel(unsigned int vcpu_index, uint64_t vaddr);

/* False for a device or no translation. */
QEMU_PLUGIN_API
bool qemu_plugin_phys_page(unsigned int vcpu_index, uint64_t vaddr,
                           uint64_t *ppage);

/*
 * The physical page the access @info, as a memory callback is given it,
 * touched at @vaddr: its own translation's, which is not the executing
 * privilege's where the access is made as another level's.  False for a
 * device or no translation.
 */
QEMU_PLUGIN_API
bool qemu_plugin_mem_phys_page(unsigned int vcpu_index,
                               qemu_plugin_meminfo_t info, uint64_t vaddr,
                               uint64_t *ppage);

/*
 * PLAN 03 §P4: "decode only, no execution, stops at kind != NONE"
 * Returns the number of InsnFacts written to @out, at most @max.
 */
QEMU_PLUGIN_API
int qemu_plugin_decode_at(unsigned int vcpu_index, uint64_t vaddr,
                          int max, InsnFacts *out);

QEMU_PLUGIN_API
void qemu_plugin_walk_mappings(unsigned int vcpu_index,
                               qemu_plugin_mapping_cb_t cb, void *userdata);

/*
 * P5 -- speculative session (03 P5, 04 §2.5)
 *
 * PLAN 03 §P5: "a back-end raise is reported in `InsnExec.raise` and
 * execution continues at the next instruction"
 * PLAN 03 §P5: "`spec_begin` fails if `paging_enabled` is false."
 *
 * SpecSession is QEMU-owned and per vCPU; a Session is the plugin's
 * handle on it, NULL when spec_begin failed.
 */
typedef struct SpecSession SpecSession;
typedef SpecSession *Session;

typedef enum SpecEnd {
    SPEC_END_TERMINATOR,
    SPEC_END_IFETCH_FAULT,
    SPEC_END_RERUN,
    SPEC_END_LIMIT,
} SpecEnd;

typedef struct Result {
    uint8_t ended_by;           /* SpecEnd */
    uint64_t insns_executed;    /* delivered `after` callbacks */
} Result;

QEMU_PLUGIN_API
Session qemu_plugin_spec_begin(unsigned int vcpu_index);

QEMU_PLUGIN_API
void qemu_plugin_spec_set_pc(Session session, uint64_t pc);

/*
 * Runs until the first kind != KIND_NONE instruction retires, and no further
 * than @limit instructions: a block that has run them and has not ended ends
 * there, by SPEC_END_LIMIT.
 * PLAN 02a §5: "the session's host memory is bounded by the plugin's budget,
 * not by a guard."
 */
QEMU_PLUGIN_API
Result qemu_plugin_spec_exec_block(Session session, uint64_t limit);

QEMU_PLUGIN_API
void qemu_plugin_spec_end(Session session);

/*
 * P7 -- never-split sequences (03 P7, 04 §2.7)
 *
 * PLAN 03 §P7: "a translation block never ends inside a registered byte
 * pattern"
 * PLAN 04 §2.7: "checks whether the block's final bytes are a proper prefix
 * of a pattern and continues through it"
 * @patterns: @n byte patterns of @len bytes each, back to back.
 *
 * Where a block would end at a clean boundary (a page's end, the
 * instruction limit, a full op buffer) inside an occurrence of a pattern,
 * it continues through the pattern one instruction at a time, onto the next
 * page where a fetch reaches it; where it cannot, it ends before the
 * pattern's first instruction, so the pattern opens the next block whole.
 * The patterns' instructions are plain register writes, which no translator
 * ends a block after for their own sake.  A pattern whose rest is on a page
 * no fetch reaches is matched by the part a fetch does reach: where it
 * opens the block the fetch of its rest is made before the block has run,
 * and its fault is the guest's, so that the pattern is whole in the block
 * translated once the guest has mapped the page.  A pattern is still cut
 * where the guest's own state ends a block at every instruction (an
 * architectural single step, an instruction-count trigger, the end of an
 * interrupt shadow) and where the emulator limits a block that a pattern
 * opens to fewer instructions than the pattern holds (a breakpoint's page,
 * a debugger's step).  A block the emulator counts out (-icount, an I/O
 * recompile) is limited as by the instruction limit.  Called once, at
 * install, before a vCPU runs; the patterns are copied and a second call is
 * refused.  @n is at least 1 and @len 1 to QEMU_PLUGIN_NOSPLIT_MAX_LEN.
 */
#define QEMU_PLUGIN_NOSPLIT_MAX_LEN 64

QEMU_PLUGIN_API
void qemu_plugin_register_nosplit_sequences(const uint8_t *patterns,
                                            size_t n, size_t len);

/*
 * P8 -- lifecycle hooks (03 P8, 04 §2.7)
 *
 * PLAN 04 §2.7: "dispatched on a vCPU thread before teardown with
 * `in_guest_insn`"
 */
typedef void (*qemu_plugin_vm_event_cb_t)(unsigned int vcpu_index,
                                          bool in_guest_insn);

typedef enum DevioDir {
    DEVIO_READ,
    DEVIO_WRITE,
    DEVIO_FLUSH,
} DevioDir;

/*
 * PLAN 04 §2.7: "owner absent when no doorbell was observed"
 * A doorbell is named by the number its callback is given, which no other
 * doorbell of the run has, and a request names the doorbell that published
 * it: what a plugin noted in that callback, on the vCPU that rang and while
 * the store was being made, is the request's, however long after and on
 * whichever thread the device issues it.  The number is never 0.
 */
typedef struct DevioRequest {
    uint64_t id;
    uint8_t dir;                /* DevioDir */
    bool has_doorbell;
    uint64_t doorbell;
    uint64_t bytes;
    uint64_t block;
} DevioRequest;

typedef void (*qemu_plugin_devio_issue_cb_t)(const DevioRequest *req);
typedef void (*qemu_plugin_devio_complete_cb_t)(uint64_t id);
typedef void (*qemu_plugin_devio_doorbell_cb_t)(unsigned int vcpu_index,
                                                uint64_t doorbell);

QEMU_PLUGIN_API
void qemu_plugin_register_vm_shutdown_cb(qemu_plugin_id_t id,
                                         qemu_plugin_vm_event_cb_t cb);

QEMU_PLUGIN_API
void qemu_plugin_register_vm_reset_cb(qemu_plugin_id_t id,
                                      qemu_plugin_vm_event_cb_t cb);

QEMU_PLUGIN_API
void qemu_plugin_register_devio_cb(qemu_plugin_id_t id,
                                   qemu_plugin_devio_issue_cb_t issue_cb,
                                   qemu_plugin_devio_complete_cb_t complete_cb,
                                   qemu_plugin_devio_doorbell_cb_t doorbell_cb);

/**
 * qemu_plugin_hold_fd() - keep a descriptor of the plugin's from the guest
 * @fd: a descriptor the plugin opened
 *
 * In user mode the guest's descriptors are the emulator's own, each the
 * lowest number free: a descriptor a plugin holds takes a number the guest
 * is given otherwise, and the guest can close it or put another in its
 * place.  This moves @fd to the highest number free and makes that number
 * none of the guest's: the guest finds nothing open there to close and
 * cannot put a descriptor there.  In system mode there is no such guest and
 * @fd stays where it is.
 * PLAN 02a §10: "the environment the guest sees is the user's, not the
 * harness's"
 *
 * Returns: the descriptor's number from here on, or -1 with errno set, the
 * descriptor closed.
 */
QEMU_PLUGIN_API
int qemu_plugin_hold_fd(int fd);

/**
 * qemu_plugin_release_fd() - close a descriptor qemu_plugin_hold_fd() gave
 * @fd: the number it returned
 *
 * Returns: what close() returns.
 */
QEMU_PLUGIN_API
int qemu_plugin_release_fd(int fd);

#endif /* QEMU_QEMU_PLUGIN_H */
