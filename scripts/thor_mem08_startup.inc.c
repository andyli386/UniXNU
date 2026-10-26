/* The native kprintf has returned; stop before native console allocation. */
extern bool serial_console_enabled;
void __attribute__((noinline))
thor_mem08_log_span_guard(const void *pointer, uint64_t bytes)
{
    extern vm_offset_t intstack_top;
    uint64_t va = (uint64_t)(uintptr_t)pointer, par, pa, last, sp;
    uint64_t top = (uint64_t)(uintptr_t)&intstack_top;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    boot_args *args = thor_entry09_vm_args;
    if (!kva_active || args == NULL || sp > top || sp < top - 0x3000ULL ||
        bytes == 0U || bytes > 0x20000ULL ||
        va < args->virtBase || va - args->virtBase >= args->memSize ||
        bytes > args->memSize - (va - args->virtBase)) thor_entry09_reset();
    pa = args->physBase + (va - args->virtBase);
    if (pa >= args->topOfKernelData || bytes > args->topOfKernelData - pa)
        thor_entry09_reset();
    last = va + bytes - 1U;
    for (uint64_t at = va; ; ) {
        __asm__ volatile("at s1e1w, %1\nisb\nmrs %0, par_el1"
            : "=r"(par) : "r"(at) : "memory");
        if ((par & 1U) ||
            (par & 0x000ffffffffff000ULL) !=
                ((pa + at - va) & ~0xfffULL) ||
            (par & 0x180ULL) != 0x100ULL ||
            ((par >> 56) != 0xffULL && (par >> 56) != 0xfeULL))
            thor_entry09_reset();
        if (at == last) break;
        uint64_t next = (at | 0xfffULL) + 1U;
        at = next > last ? last : next;
    }
}

void __attribute__((noinline))
thor_mem08_kprintf_done(boot_args *args)
{
    thor_mem07_invariants(args, 4U);
    thor_mem07_startup_state(1U);
    thor_mem07_serial_state(1U);
    thor_mem07_kprintf_state(1U);
    if (PE_state.bootArgs != args || args->CommandLine[0] != 0)
        thor_entry09_reset();
    thor_mem08_log_finished();
    thor_mem07_view(8U);
}

void __attribute__((noinline, noreturn))
thor_mem08_serial_configured(boot_args *args, uint32_t mode, uint32_t serial)
{
    thor_mem07_invariants(args, 4U);
    thor_mem07_startup_state(1U);
    thor_mem07_serial_state(1U);
    thor_mem07_kprintf_state(1U);
    thor_mem08_log_confirm();
    if (mode != 0U || serial != 0U || serial_console_enabled)
        thor_entry09_reset();
    thor_mem07_view(9U);
    thor_mem07_wait(12U);
    thor_mem07_invariants(args, 4U);
    thor_mem08_log_confirm();
    thor_mem07_view(6U);
    thor_mem07_wait(1U);
    thor_entry09_reset();
}
