#include <kern/locks_internal.h>
void __attribute__((noinline))
thor_mem08_log_lock_state(void)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    thor_mem08_log_span_guard(&log_lock, sizeof(log_lock));
    if (log_lock.lck_ticket_type != LCK_TYPE_TICKET ||
        log_lock.tu.lck_type != LCK_TYPE_TICKET || !log_lock.tu.lck_valid ||
        log_lock.tu.lck_is_pv || log_lock.lck_ticket_owner != 0U ||
        log_lock.tu.cticket != log_lock.tu.nticket)
        thor_entry09_reset();
}
