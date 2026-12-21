/* Diagnostic for the x86-64 MacHyperVSupportMonterey 1.0.0 DEBUG driver.
 * The local symbols are the driver's existing accessor, MSR writer, and logger.
 * The kernel supplies the three other functions through normal kext relocation.
 */
typedef unsigned u32;
struct header { volatile u32 type; unsigned char size; volatile unsigned char flags; };
struct delivery { u32 owner; volatile u32 writer; };
extern struct header *getPendingMessage(void *controller, u32 cpu, u32 slot);
extern void wrmsr64(u32 msr, unsigned long long value);
extern void debugLog(void *controller, const char *function, const char *format, ...);
extern const char functionName[], resultFormat[];
extern int ml_set_interrupts_enabled(int enabled);
extern int cpu_number(void);
extern void mp_rendezvous_no_intrs(void (*action)(void *), void *context);

static void acknowledge_owner(void *context);

void sendSynICEOM(void *controller, u32 owner) {
    struct header *slot = getPendingMessage(controller, owner, 2);
    slot->type = 0;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (!(slot->flags & 1u))
        return;

    int previous = ml_set_interrupts_enabled(0);
    u32 local = (u32) cpu_number();
    if (local == owner) {
        wrmsr64(0x40000084u, 0);
        ml_set_interrupts_enabled(previous);
        return;
    }
    ml_set_interrupts_enabled(previous);

    struct delivery completion = {owner, ~0u};
    mp_rendezvous_no_intrs(acknowledge_owner, &completion);
    debugLog(controller, functionName, resultFormat, local, owner, completion.writer);
}

static void acknowledge_owner(void *context) {
    struct delivery *message = context;
    u32 current = (u32) cpu_number();
    if (current == message->owner) {
        wrmsr64(0x40000084u, 0);
        message->writer = current;
    }
}
