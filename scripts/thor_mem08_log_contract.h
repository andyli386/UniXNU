/* MEM08 observes the unmodified first native kprintf path before console. */
#ifndef THOR_MEM08_LOG_CONTRACT_H
#define THOR_MEM08_LOG_CONTRACT_H
#include <stdint.h>
#define THOR_MEM08_LINE "kprintf initialized\n"
#define THOR_MEM08_LINE_BYTES 20U
#define THOR_MEM08_LOG_MAX_BYTES 64U
void thor_mem08_log_span_guard(const void *, uint64_t);
void thor_mem08_log_begin(void);
void thor_mem08_log_finished(void);
void thor_mem08_log_confirm(void);
uint32_t thor_mem08_log_is_armed(void);
void thor_mem08_log_dispatch_guard(const void *, const char *);
void thor_mem08_log_dispatch_done(void);
void thor_mem08_log_message_guard(const char *, uint32_t, uint32_t,
    uint32_t, int32_t, uint32_t);
void thor_mem08_log_message_done(void);
void thor_mem08_msgbuf_state(uint32_t);
void thor_mem08_log_lock_state(void);
void thor_mem08_log_queue_state(void);
void thor_mem08_clock_state(void);
void thor_mem08_stream_state(void);
static int
thor_mem08_message_policy(uint32_t phase, uint32_t seen, uint32_t safe,
    uint32_t logging, uint32_t addcr, int32_t replay, uint32_t newline)
{
    return phase == 2U && seen == 0U && safe == 1U && logging == 1U &&
        addcr == 0U && replay == -1 && newline <= 1U;
}
#endif
