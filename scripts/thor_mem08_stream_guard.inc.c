void __attribute__((noinline))
thor_mem08_stream_state(void)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    if (log_stream.ls_enabled ||
        zpercpu_get(oslog_s_dropped_msgcount) !=
            &__oslog_s_dropped_msgcount_early_storage)
        thor_entry09_reset();
    thor_mem08_log_span_guard(&__oslog_s_dropped_msgcount_early_storage,
        sizeof(__oslog_s_dropped_msgcount_early_storage));
}
