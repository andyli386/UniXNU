void __attribute__((noinline))
thor_mem08_clock_state(void)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    if (rtclock_sec_divisor != 19200000U || rtclock_usec_divisor != 19U ||
        rtclock_timebase_const.numer != 625U || rtclock_timebase_const.denom != 12U ||
        timebase_validation != 0U)
        thor_entry09_reset();
}
