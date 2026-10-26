/* MEM06 validates the native debug low-global mapping as a bounded prerequisite.
 * This is an explicit diagnostic call, not evidence of reaching machine_init. */
static uint32_t gThorMem06GlobalsPhase;
static uint64_t gThorMem06GlobalLeaf, gThorMem06AvailBefore;
extern void thor_mem06_native_global_preflight(void);

static uint64_t
thor_mem06_expected_global(void)
{
    uint64_t value = (kvtophys((vm_offset_t)&lowGlo) & ~0xfffULL) |
        ARM_PTE_AP(AP_RONA) | ARM_PTE_NX | ARM_PTE_PNX | ARM_PTE_AF | ARM_PTE_TYPE |
        ARM_PTE_ATTRINDX(CACHE_ATTRINDX_WRITEBACK) | ARM_PTE_SH(SH_OUTER_MEMORY);
#if __ARM_KERNEL_PROTECT__
    value |= ARM_PTE_NG;
#endif
    return value;
}

static void __attribute__((noinline))
thor_mem06_globals_begin(boot_args *args)
{
    uint64_t before;
    const uint64_t alias = LOW_GLOBAL_BASE_ADDRESS + 0x2000ULL;
    if (args != thor_entry09_vm_args || gThorMem06GlobalsPhase ||
        gThorGridMask != 0x7fffU || !kva_active ||
        THOR_GRID_L3_START != THOR_MEM06_GRID_FIRST ||
        gThorHw07L3[THOR_MEM06_GLOBAL_SLOT] != 0ULL ||
        current_thread()->machine.preemption_count != 0U)
        thor_entry09_reset();
    thor_mem05_original_write((uint64_t)(uintptr_t)&gThorHw07L3[THOR_MEM06_GLOBAL_SLOT],8ULL);
    __asm__ volatile("at s1e1r, %1\nisb\nmrs %0, par_el1" : "=r"(before) : "r"(alias) : "memory");
    if (!(before & 1ULL)) thor_entry09_reset();
    thor_mem06_native_global_preflight();
    gThorMem06GlobalLeaf = thor_mem06_expected_global();
    gThorMem06AvailBefore = avail_start;
    gThorMem06GlobalsPhase = 1U;
}

void thor_mem06_global_write_guard(uint64_t slot, uint64_t value);
void __attribute__((noinline))
thor_mem06_global_write_guard(uint64_t slot, uint64_t value)
{
    uint64_t owned = (uint64_t)(uintptr_t)&gThorHw07L3[THOR_MEM06_GLOBAL_SLOT];
    if (!thor_mem06_global_policy(gThorMem06GlobalsPhase,slot,owned,
            gThorHw07L3[THOR_MEM06_GLOBAL_SLOT],value,gThorMem06GlobalLeaf) ||
        gThorMem06GlobalLeaf != thor_mem06_expected_global() ||
        avail_start != gThorMem06AvailBefore || gThorGridMask != 0x7fffU)
        thor_entry09_reset();
    gThorMem06GlobalsPhase = 2U;
}

static void __attribute__((noinline))
thor_mem06_globals_finish(boot_args *args)
{
    uint64_t read_par, write_par, ttbr0, ttbr1, vbar, daif;
    const uint64_t alias = LOW_GLOBAL_BASE_ADDRESS + 0x2000ULL;
    const uint64_t fb_flags = ARM_PTE_TYPE_VALID | ARM_PTE_AF | ARM_PTE_SH(SH_INNER_MEMORY) |
        ARM_PTE_ATTRINDX(CACHE_ATTRINDX_WRITETHRU) | ARM_PTE_AP(AP_RWNA) | ARM_PTE_PNX | ARM_PTE_NX;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(ttbr0));
    __asm__ volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1));
    __asm__ volatile("mrs %0, vbar_el1" : "=r"(vbar));
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    if (args != thor_entry09_vm_args || gThorMem06GlobalsPhase != 2U ||
        gThorGridMask != 0x7fffU || !kva_active || avail_start != gThorMem06AvailBefore ||
        first_avail != avail_start || gThorMem05Allocated != gThorMem05Registered ||
        thor_mem05_ptd_remaining() != THOR_MEM05_INITIAL_PTDS - gThorMem05Allocated ||
        current_thread()->machine.preemption_count != 0U || (daif & 0x3c0ULL) != 0x3c0ULL ||
        (ttbr0 & TTBR_BADDR_MASK) != (invalid_ttep & TTBR_BADDR_MASK) ||
        (ttbr1 & TTBR_BADDR_MASK) != (cpu_ttep & TTBR_BADDR_MASK) ||
        vbar != (uint64_t)(uintptr_t)&LowExceptionVectorBase)
        thor_entry09_reset();
    for (uint32_t i = 0; i < 512U; i++) {
        uint64_t expected = 0ULL;
        if (i == THOR_MEM06_GLOBAL_SLOT) expected = gThorMem06GlobalLeaf;
        else if (i >= THOR_GRID_L3_START && i < THOR_GRID_L3_START + THOR_GRID_FB_PAGES)
            expected = (THOR_GRID_FB_START + (i-THOR_GRID_L3_START)*ARM_PGBYTES) | fb_flags;
        else if (i >= THOR_HW07_L3_START && i < THOR_HW07_L3_START + THOR_HW07_FB_PAGES)
            expected = (THOR_HW07_FB_START + (i-THOR_HW07_L3_START)*ARM_PGBYTES) | fb_flags;
        if (gThorHw07L3[i] != expected || invalid_tte[i] != 0ULL) thor_entry09_reset();
    }
    __asm__ volatile("at s1e1r, %1\nisb\nmrs %0, par_el1" : "=r"(read_par) : "r"(alias) : "memory");
    __asm__ volatile("at s1e1w, %1\nisb\nmrs %0, par_el1" : "=r"(write_par) : "r"(alias) : "memory");
    if ((read_par & 1ULL) || !(write_par & 1ULL) ||
        (read_par & 0x000ffffffffff000ULL) != (gThorMem06GlobalLeaf & 0x000ffffffffff000ULL))
        thor_entry09_reset();
    for (uint32_t i = 0; i < THOR_GRID_FB_PAGES; i++)
        if (!thor_hw07_writable_pa(THOR_GRID_ALIAS+i*ARM_PGBYTES,THOR_GRID_FB_START+i*ARM_PGBYTES))
            thor_entry09_reset();
    for (uint32_t i = 0; i < THOR_HW07_FB_PAGES; i++)
        if (!thor_hw07_writable_pa(THOR_HW07_ALIAS+i*ARM_PGBYTES,THOR_HW07_FB_START+i*ARM_PGBYTES))
            thor_entry09_reset();
    gThorMem06GlobalsPhase = 3U;
}
