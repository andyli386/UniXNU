/* MEM05: retain the original pre-switch ledger; separately budget post-pmap L3s. */
#include "thor_mem05_vm_contract.h"
static struct thor_mem05_plan gThorMem05Plan;
static uint64_t gThorMem05First;
static uint32_t gThorMem05Active, gThorMem05Allocated, gThorMem05Registered;
extern uint32_t thor_mem05_ptd_remaining(void);
extern void thor_mem05_pmap_page_check(uint64_t ptp, uint64_t va);

static void __attribute__((noinline))
thor_mem05_original_write(uint64_t va, uint64_t bytes)
{
    uint64_t first, last, address;
    thor_mem04_protected_before(va, bytes, gThorMem04PmapStart);
    address = va + bytes - 1ULL;
    __asm__ volatile("at s1e1w, %1\nisb\nmrs %0, par_el1"
        : "=r"(first) : "r"(va) : "memory");
    __asm__ volatile("at s1e1w, %1\nisb\nmrs %0, par_el1"
        : "=r"(last) : "r"(address) : "memory");
    if ((va >> 48) != 0xffffULL || (first & 1ULL) || (last & 1ULL) ||
        (first & 0x000ffffffffff000ULL) != (kvtophys(va) & ~0xfffULL) ||
        (last & 0x000ffffffffff000ULL) != (kvtophys(address) & ~0xfffULL))
        thor_entry09_reset();
}

static void __attribute__((noinline))
thor_mem05_preemption_probe(void)
{
    uint64_t daif;
    thread_t thread = current_thread();
    if (thread == THREAD_NULL) thor_entry09_reset();
    uint64_t address = (uint64_t)(uintptr_t)&thread->machine.preemption_count;
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    thor_mem05_original_write(address, sizeof(thread->machine.preemption_count));
    if (thread == THREAD_NULL || (address >> 48) != 0xffffULL ||
        (daif & 0x3c0ULL) != 0x3c0ULL ||
        thread->machine.preemption_count != 0U) thor_entry09_reset();
}

static tt_entry_t * __attribute__((noinline))
thor_mem05_l2_slot(uint64_t va)
{
    const uint64_t mask = 0x0000fffffffff000ULL;
    uint64_t entry = cpu_tte[(va & ARM_TT_L1_INDEX_MASK) >> ARM_TT_L1_SHIFT];
    uint64_t pa = entry & mask;
    if ((entry & 3ULL) != 3ULL || pa < gThorEntry09VmReport.first ||
        pa >= gThorEntry09VmReport.final_avail ||
        (pa - gThorEntry09VmReport.first) % ARM_PGBYTES) thor_entry09_reset();
    thor_mem04_ram_rw(pa);
    return &((tt_entry_t *)(uintptr_t)phystokv(pa))[(va & ARM_TT_L2_INDEX_MASK) >> ARM_TT_L2_SHIFT];
}

static uint64_t
thor_mem05_expected_va(uint32_t page)
{
    if (page >= gThorMem05Plan.total_pages) thor_entry09_reset();
    if (page < gThorMem05Plan.heap_pages)
        return gThorMem05Plan.heap_start + page * ARM_TT_L2_SIZE;
    return gThorMem05Plan.window_start +
        (page - gThorMem05Plan.heap_pages) * ARM_TT_L2_SIZE;
}

static void __attribute__((noinline))
thor_mem05_vm_enter(boot_args *args, uint64_t next)
{
    if (args != thor_entry09_vm_args || !kva_active || gThorGridMask != 0x3fffU ||
        gThorMem05Active || gThorMem05Allocated || gThorMem05Registered ||
        avail_start != gThorMem04PmapEnd ||
        args->Video.v_height != 3200 || args->Video.v_rowBytes != 1440U * 4U ||
        !thor_mem05_make_plan(next, mem_size,
            (uint64_t)args->Video.v_height * args->Video.v_rowBytes,
            PE_EARLY_BOOT_VA, VM_MAX_KERNEL_ADDRESS, &gThorMem05Plan) ||
        !thor_mem05_allocation_allowed(&gThorMem05Plan, avail_start, avail_end,
            avail_start, 0U) || thor_mem05_ptd_remaining() != THOR_MEM05_INITIAL_PTDS)
        thor_entry09_reset();
    thor_mem05_preemption_probe();
    thor_mem05_original_write((uint64_t)(uintptr_t)&lowGlo, sizeof(lowGlo));
    gThorMem05First = avail_start;
    for (uint32_t i = 0; i < gThorMem05Plan.total_pages; i++) {
        thor_mem04_ram_rw(gThorMem05First + i * ARM_PGBYTES);
        if (*thor_mem05_l2_slot(thor_mem05_expected_va(i)) != 0ULL)
            thor_entry09_reset();
    }
    gThorMem05Active = 1U;
    thor_vm_grid_stage(14U, THOR_MEM04_COLOR_0E);
}

static void __attribute__((noinline))
thor_mem05_vm_allocate(boolean_t map_static)
{
    if (!kva_active || map_static || gThorMem05Active != 1U ||
        gThorGridMask != 0x7fffU || gThorMem05Allocated != gThorMem05Registered ||
        !thor_mem05_allocation_allowed(&gThorMem05Plan, gThorMem05First,
            avail_end, avail_start, gThorMem05Allocated)) thor_entry09_reset();
    thor_mem04_ram_rw(avail_start);
    thor_mem04_ram_rw(avail_start + ARM_PGBYTES - 1ULL);
    ++gThorMem05Allocated;
}

static void __attribute__((noinline))
thor_mem05_l3_before(uint64_t ptp, uint64_t va, tt_entry_t *slot)
{
    if (gThorMem05Active != 1U || gThorMem05Allocated != gThorMem05Registered + 1U ||
        va != thor_mem05_expected_va(gThorMem05Registered) ||
        ptp != phystokv(gThorMem05First + gThorMem05Registered * ARM_PGBYTES) ||
        slot != thor_mem05_l2_slot(va) || *slot != 0ULL ||
        current_thread()->machine.preemption_count != 1U ||
        thor_mem05_ptd_remaining() != THOR_MEM05_INITIAL_PTDS - gThorMem05Registered)
        thor_entry09_reset();
}

static void __attribute__((noinline))
thor_mem05_l3_after(uint64_t ptp, uint64_t va, tt_entry_t *slot)
{
    uint64_t pa = gThorMem05First + gThorMem05Registered * ARM_PGBYTES;
    uint64_t expected = pa_to_tte(pa) | ARM_TTE_TYPE_TABLE | ARM_TTE_VALID | ARM_DYNAMIC_TABLE_XN;
    if (gThorMem05Active != 1U || gThorMem05Allocated != gThorMem05Registered + 1U ||
        va != thor_mem05_expected_va(gThorMem05Registered) ||
        ptp != phystokv(pa) || slot != thor_mem05_l2_slot(va) || *slot != expected ||
        thor_mem05_ptd_remaining() != THOR_MEM05_INITIAL_PTDS - gThorMem05Allocated)
        thor_entry09_reset();
    for (uint32_t i = 0; i < 512U; i++)
        if (((pt_entry_t *)(uintptr_t)ptp)[i] != 0ULL) thor_entry09_reset();
    thor_mem05_pmap_page_check(ptp, va);
    ++gThorMem05Registered;
}

void __attribute__((noinline))
thor_mem05_ptd_guard(uint32_t remaining, uint64_t head)
{
    uint64_t first = phystokv(gThorMem04PmapStart + 40ULL * ARM_PGBYTES);
    if (gThorMem05Active != 1U ||
        gThorMem05Registered >= gThorMem05Plan.total_pages ||
        gThorMem05Allocated != gThorMem05Registered + 1U ||
        remaining != THOR_MEM05_INITIAL_PTDS - gThorMem05Registered ||
        remaining == 0U || head < first || head >= first + 2ULL * ARM_PGBYTES ||
        (head & 63ULL) || ((head & (ARM_PGBYTES - 1ULL)) / 64ULL) >= 51ULL)
        thor_entry09_reset();
}

static void thor_mem06_globals_begin(boot_args *args);
static void thor_mem06_globals_finish(boot_args *args);

void __attribute__((noinline, noreturn))
thor_mem06_vm_returned(boot_args *args)
{
    uint64_t freq, start, last, now, stall = 0, ttbr0, ttbr1, vbar, sp;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(ttbr0));
    __asm__ volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    __asm__ volatile("mrs %0, vbar_el1" : "=r"(vbar));
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    if (args != thor_entry09_vm_args || gThorMem05Active != 1U ||
        gThorGridMask != 0x7fffU || !kva_active ||
        gThorMem05Allocated != gThorMem05Plan.total_pages ||
        gThorMem05Registered != gThorMem05Allocated ||
        avail_start != gThorMem05First + gThorMem05Allocated * ARM_PGBYTES ||
        first_avail != avail_start ||
        (ttbr0 & TTBR_BADDR_MASK) != (invalid_ttep & TTBR_BADDR_MASK) ||
        (ttbr1 & TTBR_BADDR_MASK) != (cpu_ttep & TTBR_BADDR_MASK) ||
        vbar != (uint64_t)(uintptr_t)&LowExceptionVectorBase ||
        (sp >> 48) != 0xffffULL || !thor_vm_s1e1r_ok(sp) ||
        thor_vm_s1e1r_ok(gPhysBase) || thor_vm_s1e1r_ok(THOR_GRID_FB_START) ||
        lowGlo.lgStaticAddr != args->topOfKernelData ||
        lowGlo.lgStaticSize != avail_start - args->topOfKernelData ||
        lowGlo.lgVmFirstPhys != gPhysBase || lowGlo.lgVmLastPhys != avail_end ||
        lowGlo.lgPhysMapBase != physmap_base || lowGlo.lgPhysMapEnd != physmap_end ||
        thor_mem05_ptd_remaining() != THOR_MEM05_INITIAL_PTDS - gThorMem05Allocated)
        thor_entry09_reset();
    thor_mem05_preemption_probe();
    const uint64_t leaf = ARM_PTE_TYPE_VALID | ARM_PTE_AF | ARM_PTE_SH(SH_INNER_MEMORY) |
        ARM_PTE_ATTRINDX(CACHE_ATTRINDX_WRITETHRU) | ARM_PTE_AP(AP_RWNA) | ARM_PTE_PNX | ARM_PTE_NX;
    for (uint32_t i = 0; i < 512U; i++) {
        uint64_t expected = 0;
        if (i >= THOR_GRID_L3_START && i < THOR_GRID_L3_START + THOR_GRID_FB_PAGES) expected = (THOR_GRID_FB_START + (i-THOR_GRID_L3_START) * ARM_PGBYTES) | leaf;
        else if (i >= THOR_HW07_L3_START && i < THOR_HW07_L3_START + THOR_HW07_FB_PAGES)
            expected = (THOR_HW07_FB_START + (i - THOR_HW07_L3_START) * ARM_PGBYTES) | leaf;
        if (gThorHw07L3[i] != expected || invalid_tte[i] != 0ULL) thor_entry09_reset();
    }
    for (uint32_t i = 0; i < gThorMem05Allocated; i++) {
        uint64_t va = thor_mem05_expected_va(i);
        uint64_t pa = gThorMem05First + i * ARM_PGBYTES;
        uint64_t expected = pa_to_tte(pa) | ARM_TTE_TYPE_TABLE | ARM_TTE_VALID | ARM_DYNAMIC_TABLE_XN;
        if (*thor_mem05_l2_slot(va) != expected) thor_entry09_reset();
        thor_mem04_ram_rw(pa);
        thor_mem05_pmap_page_check(phystokv(pa), va);
    }
    /* MEM06 preserves all aliases while reserving native low-global slot2. */
    for (uint32_t i = 0; i < THOR_GRID_FB_PAGES; i++)
        if (!thor_hw07_writable_pa(THOR_GRID_ALIAS + i * ARM_PGBYTES,
            THOR_GRID_FB_START + i * ARM_PGBYTES)) thor_entry09_reset();
    for (uint32_t i = 0; i < THOR_HW07_FB_PAGES; i++)
        if (!thor_hw07_writable_pa(THOR_HW07_ALIAS + i * ARM_PGBYTES,
            THOR_HW07_FB_START + i * ARM_PGBYTES)) thor_entry09_reset();
    thor_mem06_globals_begin(args);
    pmap_map_globals();
    thor_mem06_globals_finish(args);
    thor_vm_grid_stage(15U, THOR_MEM04_COLOR_0F);
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq != 19200000ULL) thor_entry09_reset();
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(start)); last = start;
    for (uint32_t i = 0; i < 0x40000000U; i++) {
        __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(now));
        if (now == last) { if (++stall > 4096ULL) break; } else stall = 0;
        if (now - start >= freq * 12ULL) break;
        last = now;
    }
    thor_entry09_reset();
}
