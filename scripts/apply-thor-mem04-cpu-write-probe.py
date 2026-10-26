#!/usr/bin/env python3
"""Validate the exact native BootCpuData cpu_number virtual write before pmap."""
from pathlib import Path
R=Path(__file__).resolve().parents[1];p=R/'.cache/xnu-work/osfmk/arm64/thor_entry09_vm.inc.c';s=p.read_text()
needle='    gThorMem04LockGroups=thor_mem04_lock_group_budget(1U);';assert s.count(needle)==1
code='''    /* Native pmap_cpu_data_init writes this original CPU-data VA, not a
     * phystokv alias. Revalidate the existing boot-thread chain and that VA. */
    _Static_assert(__builtin_offsetof(cpu_data_t,cpu_pmap_cpu_data.cpu_number)==0x280, "MEM04 native CPU-number ABI");
    thread_t thread=current_thread();
    if(thread==THREAD_NULL || thread->machine.CpuDatap!=&BootCpuData ||
        BootCpuData.cpu_active_thread!=thread)thor_entry09_reset();
    uint64_t cpu_va=(uint64_t)(uintptr_t)&BootCpuData.cpu_pmap_cpu_data.cpu_number,cpu_par,cpu_pa;
    thor_mem04_protected_before(cpu_va,sizeof(BootCpuData.cpu_pmap_cpu_data.cpu_number),first);
    __asm__ volatile("at s1e1w, %1\\nisb\\nmrs %0, par_el1"
        :"=r"(cpu_par):"r"(cpu_va):"memory");
    cpu_pa=(cpu_par&0x000ffffffffff000ULL)|(cpu_va&0xfffULL);
    if((cpu_par&1ULL) || cpu_pa<gPhysBase || cpu_pa>=first ||
        first-cpu_pa<sizeof(BootCpuData.cpu_pmap_cpu_data.cpu_number) || (cpu_par&0x180ULL)!=0x100ULL ||
        ((cpu_par>>56)!=0xffULL && (cpu_par>>56)!=0xfeULL))thor_entry09_reset();
'''
s=s.replace(needle,code+needle);p.write_text(s)
