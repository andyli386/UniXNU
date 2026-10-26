/* This executes only after the actual early arm_vm_init has returned.
 * It keeps the native arm_init order through STARTUP_SUB_KPRINTF, then stops.
 * No serial device is present in the fixed 800-byte ADT. No console is run. */
#include <kern/startup.h>
#include <kern/boot_progress.h>
#include <kern/debug.h>
#include <pexpert/pexpert.h>
#include <pexpert/arm/consistent_debug.h>
#include <console/serial_protos.h>
static uint32_t gThorMem07Phase;
static uint64_t gThorMem07AvailBefore;
extern vm_offset_t pe_arm_get_soc_base_phys(void);
extern void thor_mem07_serial_state(uint32_t);
extern void thor_mem07_startup_state(uint32_t);
extern void thor_mem07_kprintf_state(uint32_t);
extern void console_write_unbuffered(char);

static void __attribute__((noinline))
thor_mem07_view(uint32_t view)
{
    if (view >= THOR_MEM07_VIEW_COUNT || !gThorGridReady)
        thor_entry09_reset();
    gThorMem07View = view;
    thor_vm_grid_paint(15U, THOR_MEM04_COLOR_0F);
}

static void __attribute__((noinline))
thor_mem07_invariants(boot_args *args, uint32_t expected)
{
    uint64_t ttbr0, ttbr1, vbar, daif;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(ttbr0));
    __asm__ volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    __asm__ volatile("mrs %0, vbar_el1" : "=r"(vbar));
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    if (args != thor_entry09_vm_args || !kva_active ||
        !thor_mem07_phase_policy(gThorMem07Phase, expected, avail_start,
            gThorMem07AvailBefore, gThorHw07L3[2U], gThorGridMask) ||
        first_avail != avail_start ||
        current_thread()->machine.preemption_count != 0U ||
        (daif & 0x3c0ULL) != 0x3c0ULL ||
        (ttbr0 & TTBR_BADDR_MASK) != (invalid_ttep & TTBR_BADDR_MASK) ||
        (ttbr1 & TTBR_BADDR_MASK) != (cpu_ttep & TTBR_BADDR_MASK) ||
        vbar != (uint64_t)(uintptr_t)&LowExceptionVectorBase ||
        gThorMem05Allocated != gThorMem05Registered ||
        thor_mem05_ptd_remaining() != THOR_MEM05_INITIAL_PTDS - gThorMem05Allocated)
        thor_entry09_reset();
    const uint64_t leaf = ARM_PTE_TYPE_VALID | ARM_PTE_AF |
        ARM_PTE_SH(SH_INNER_MEMORY) | ARM_PTE_ATTRINDX(CACHE_ATTRINDX_WRITETHRU) |
        ARM_PTE_AP(AP_RWNA) | ARM_PTE_PNX | ARM_PTE_NX;
    for (uint32_t i = 0; i < 512U; i++) {
        uint64_t value = 0ULL;
        if (i >= THOR_GRID_L3_START && i < THOR_GRID_L3_START + THOR_GRID_FB_PAGES)
            value = (THOR_GRID_FB_START + (i-THOR_GRID_L3_START)*ARM_PGBYTES) | leaf;
        else if (i >= THOR_HW07_L3_START && i < THOR_HW07_L3_START + THOR_HW07_FB_PAGES)
            value = (THOR_HW07_FB_START + (i-THOR_HW07_L3_START)*ARM_PGBYTES) | leaf;
        if (gThorHw07L3[i] != value || invalid_tte[i] != 0ULL)
            thor_entry09_reset();
    }
    for (uint32_t i = 0; i < THOR_GRID_FB_PAGES; i++)
        if (!thor_hw07_writable_pa(THOR_GRID_ALIAS+i*ARM_PGBYTES,
                THOR_GRID_FB_START+i*ARM_PGBYTES)) thor_entry09_reset();
    for (uint32_t i = 0; i < THOR_HW07_FB_PAGES; i++)
        if (!thor_hw07_writable_pa(THOR_HW07_ALIAS+i*ARM_PGBYTES,
                THOR_HW07_FB_START+i*ARM_PGBYTES)) thor_entry09_reset();
}

void __attribute__((noinline))
thor_mem07_after_vm(boot_args *args)
{
    DTEntry entry = NULL;
    void const *property = NULL;
    unsigned int size = 0;
    if (gThorMem07Phase || gThorMem07AvailBefore ||
        args->deviceTreeLength != 800U ||
        PE_state.deviceTreeHead != args->deviceTreeP ||
        PE_state.deviceTreeSize != 800U || debug_boot_arg != 0U ||
        startup_phase != STARTUP_SUB_LOCKS || startup_debug != STARTUP_DEBUG_NONE ||
        !disable_serial_output || !disable_kprintf_output || boot_progress_active() ||
        pe_arm_get_soc_base_phys() != 0 || PE_consistent_debug_enabled() ||
        SecureDTFindEntry("name", "arm-io", &entry) == kSuccess ||
        SecureDTLookupEntry(NULL, "/chosen", &entry) != kSuccess ||
        SecureDTGetProperty(entry, "consistent-debug-root", &property, &size) == kSuccess)
        thor_entry09_reset();
    thor_mem07_vm_return_checks(args);
    gThorMem07AvailBefore = avail_start;
    thor_mem07_invariants(args, 0U);
    thor_mem07_serial_state(0U);
    thor_mem07_kprintf_state(0U);
    thor_mem07_startup_state(0U);
    gThorMem07Phase = 1U;
    thor_mem07_view(1U);
}

void __attribute__((noinline))
thor_mem07_debug_returned(boot_args *args)
{
    thor_mem07_invariants(args, 1U);
    if (PE_consistent_debug_enabled()) thor_entry09_reset();
    gThorMem07Phase = 2U;
    thor_mem07_view(2U);
}

void __attribute__((noinline))
thor_mem07_serial_returned(boot_args *args, uint32_t serial_exists)
{
    thor_mem07_invariants(args, 2U);
    if (serial_exists) thor_entry09_reset();
    thor_mem07_serial_state(1U);
    thor_mem07_startup_state(0U);
    thor_mem07_kprintf_state(0U);
    gThorMem07Phase = 3U;
    thor_mem07_view(3U);
    thor_mem07_view(4U);
}

static void __attribute__((noinline))
thor_mem07_wait(uint32_t seconds)
{
    uint64_t freq, start, last, now, stall = 0;
    if (seconds == 0U || seconds > 12U) thor_entry09_reset();
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq != 19200000ULL) thor_entry09_reset();
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(start)); last = start;
    for (uint32_t i = 0; i < 0x40000000U; i++) {
        __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(now));
        if (now == last) { if (++stall > 4096ULL) break; } else stall = 0;
        if (now - start >= freq * seconds) break;
        last = now;
    }
}

void __attribute__((noinline, noreturn))
thor_mem07_kprintf_returned(boot_args *args)
{
    thor_mem07_invariants(args, 3U);
    thor_mem07_startup_state(1U);
    thor_mem07_serial_state(1U);
    thor_mem07_kprintf_state(1U);
    gThorMem07Phase = 4U;
    gThorMem07View = 5U;
    thor_vm_grid_stage(15U, THOR_MEM04_COLOR_0F);
    thor_mem07_wait(12U);
    thor_mem07_invariants(args, 4U);
    thor_mem07_view(6U);
    thor_mem07_wait(1U);
    thor_entry09_reset();
}
