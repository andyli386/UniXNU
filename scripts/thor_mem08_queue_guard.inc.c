void __attribute__((noinline))
thor_mem08_log_queue_state(void)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    log_queue_t q = PERCPU_GET(oslog_queue);
    if (current_percpu_base() != 0U || q != PERCPU_GET_MASTER(oslog_queue))
        thor_entry09_reset();
    thor_mem08_log_span_guard(q, sizeof(*q));
    if (q->lq_ready || q->lq_suspend || q->lq_mem_set || q->lq_mem_size ||
        q->lq_cnt_mem_active || q->lq_cnt_mem_avail || q->lq_mem_handler ||
        q->lq_req_mem || q->lq_mem_state != LQ_MEM_STATE_READY ||
        q->lq_req_state != LQ_REQ_STATE_INVALID)
        thor_entry09_reset();
#define THOR_MEM08_QUEUE_COUNTER(name) do { \
    if (zpercpu_get(name) != &__##name##_early_storage) thor_entry09_reset(); \
    thor_mem08_log_span_guard(&__##name##_early_storage, sizeof(__##name##_early_storage)); \
} while (0)
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_received);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_rejected_fh);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_queued);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_sent);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_dropped_nomem);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_dropped_off);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_mem_allocated);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_mem_released);
    THOR_MEM08_QUEUE_COUNTER(log_queue_cnt_mem_failed);
#undef THOR_MEM08_QUEUE_COUNTER
}
