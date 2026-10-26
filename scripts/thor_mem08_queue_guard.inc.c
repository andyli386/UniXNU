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
}
