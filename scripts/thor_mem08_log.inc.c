/* Included only in libkern/os/log.c for its private early logging state. */
static uint32_t gThorMem08LogPhase, gThorMem08MessagePhase;
static uint64_t gThorMem08TotalBefore, gThorMem08MessageBefore;
extern uint64_t mach_absolutetime_asleep;
extern vm_offset_t segLOWESTTEXT;
extern void thor_entry09_reset(void) __attribute__((noreturn));

static void __attribute__((noinline))
thor_mem08_log_counter_targets(void)
{
#define THOR_MEM08_COUNTER_TARGET(name) do { \
    if (zpercpu_get(name) != &__##name##_early_storage) thor_entry09_reset(); \
    thor_mem08_log_span_guard(&__##name##_early_storage, sizeof(__##name##_early_storage)); \
} while (0)
    THOR_MEM08_COUNTER_TARGET(oslog_p_total_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_metadata_saved_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_metadata_dropped_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_signpost_saved_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_signpost_dropped_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_error_count);
    THOR_MEM08_COUNTER_TARGET(oslog_p_saved_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_dropped_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_boot_dropped_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_coprocessor_total_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_coprocessor_dropped_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_p_unresolved_kc_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_msgbuf_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_msgbuf_dropped_msgcount);
    THOR_MEM08_COUNTER_TARGET(oslog_subsystem_count);
    THOR_MEM08_COUNTER_TARGET(oslog_subsystem_found);
    THOR_MEM08_COUNTER_TARGET(oslog_subsystem_dropped);
#undef THOR_MEM08_COUNTER_TARGET
}

static void __attribute__((noinline))
thor_mem08_log_common(void)
{
    uint64_t daif;
    kc_format_t kind = KCFormatUnknown;
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    if (startup_phase != STARTUP_SUB_KPRINTF || startup_debug != STARTUP_DEBUG_NONE ||
        (daif & 0x3c0ULL) != 0x3c0ULL || oslog_is_safe() ||
        oslog_disabled || oslog_boot_done || atm_get_diagnostic_config() != 0U ||
        kernel_firehose_addr != 0 || mach_absolutetime_asleep != 0U ||
        !PE_get_primary_kc_format(&kind) ||
        (kind != KCFormatStatic && kind != KCFormatKCGEN) ||
        segLOWESTTEXT == 0U || (segLOWESTTEXT >> 48) != 0xffffULL ||
        PE_get_kc_baseaddress(KCKindPrimary) != (void *)segLOWESTTEXT)
        thor_entry09_reset();
    const uint8_t *p = (const uint8_t *)&os_log_mem;
    for (uint32_t i = 0; i < sizeof(os_log_mem); i++)
        if (p[i] != 0U) thor_entry09_reset();
    thor_mem08_clock_state();
    thor_mem08_log_lock_state();
    thor_mem08_log_queue_state();
    thor_mem08_stream_state();
    thor_mem08_log_counter_targets();
}

uint32_t __attribute__((noinline))
thor_mem08_log_is_armed(void)
{
    return gThorMem08LogPhase != 0U;
}

void __attribute__((noinline))
thor_mem08_log_begin(void)
{
    if (gThorMem08LogPhase || gThorMem08MessagePhase) thor_entry09_reset();
    thor_mem08_log_span_guard(&gThorMem08LogPhase, sizeof(gThorMem08LogPhase));
    thor_mem08_log_span_guard(&gThorMem08MessagePhase, sizeof(gThorMem08MessagePhase));
    thor_mem08_log_span_guard(&gThorMem08TotalBefore, sizeof(gThorMem08TotalBefore));
    thor_mem08_log_span_guard(&gThorMem08MessageBefore, sizeof(gThorMem08MessageBefore));
    thor_mem08_log_span_guard(&firehose_boot_chunk, sizeof(firehose_boot_chunk));
    thor_mem08_log_common();
    thor_mem08_msgbuf_state(0U);
    gThorMem08TotalBefore = __oslog_p_total_msgcount_early_storage;
    gThorMem08MessageBefore = __oslog_msgbuf_msgcount_early_storage;
    if (gThorMem08TotalBefore == UINT64_MAX || gThorMem08MessageBefore == UINT64_MAX)
        thor_entry09_reset();
    gThorMem08LogPhase = 1U;
}

void __attribute__((noinline))
thor_mem08_log_dispatch_guard(const void *handle, const char *format)
{
    if (gThorMem08LogPhase == 0U) return;
    if (gThorMem08LogPhase != 1U || gThorMem08MessagePhase != 0U ||
        handle != OS_LOG_DEFAULT ||
        memcmp(format, THOR_MEM08_LINE, THOR_MEM08_LINE_BYTES + 1U) != 0)
        thor_entry09_reset();
    thor_mem08_log_common();
    gThorMem08LogPhase = 2U;
}

void __attribute__((noinline))
thor_mem08_log_message_guard(const char *format, uint32_t safe,
    uint32_t logging, uint32_t addcr, int32_t replay, uint32_t newline)
{
    if (gThorMem08LogPhase == 0U) return;
    if (!thor_mem08_message_policy(gThorMem08LogPhase, gThorMem08MessagePhase,
            safe, logging, addcr, replay, newline) ||
        memcmp(format, THOR_MEM08_LINE, THOR_MEM08_LINE_BYTES + 1U) != 0)
        thor_entry09_reset();
    thor_mem08_log_common();
    gThorMem08MessagePhase = 1U;
}

void __attribute__((noinline))
thor_mem08_log_message_done(void)
{
    if (gThorMem08LogPhase == 0U) return;
    if (gThorMem08LogPhase != 2U || gThorMem08MessagePhase != 1U)
        thor_entry09_reset();
    thor_mem08_msgbuf_state(1U);
    gThorMem08MessagePhase = 2U;
}

void __attribute__((noinline))
thor_mem08_log_dispatch_done(void)
{
    if (gThorMem08LogPhase == 0U) return;
    if (gThorMem08LogPhase != 2U || gThorMem08MessagePhase != 2U ||
        __oslog_p_total_msgcount_early_storage != gThorMem08TotalBefore + 1U ||
        __oslog_msgbuf_msgcount_early_storage != gThorMem08MessageBefore + 1U)
        thor_entry09_reset();
    thor_mem08_log_common();
    gThorMem08LogPhase = 3U;
}

void __attribute__((noinline))
thor_mem08_log_finished(void)
{
    if (gThorMem08LogPhase != 3U || gThorMem08MessagePhase != 2U)
        thor_entry09_reset();
    thor_mem08_log_common();
    thor_mem08_msgbuf_state(1U);
    gThorMem08LogPhase = 4U;
}

void __attribute__((noinline))
thor_mem08_log_confirm(void)
{
    if (gThorMem08LogPhase != 4U || gThorMem08MessagePhase != 2U ||
        __oslog_p_total_msgcount_early_storage != gThorMem08TotalBefore + 1U ||
        __oslog_msgbuf_msgcount_early_storage != gThorMem08MessageBefore + 1U)
        thor_entry09_reset();
    thor_mem08_log_common();
    thor_mem08_msgbuf_state(1U);
}
