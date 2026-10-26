#!/usr/bin/env python3
"""Add the bounded, guarded native pmap_bootstrap frontier after MEM03."""
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'.cache/xnu-work'
h='''/* MEM04 native non-MONITOR 4KiB/64MiB pmap allocation contract. */
#ifndef THOR_MEM04_PMAP_CONTRACT_H
#define THOR_MEM04_PMAP_CONTRACT_H
#define THOR_MEM04_PMAP_DATA_PAGES 42U
#define THOR_MEM04_PMAP_TOTAL_PAGES 43U
#define THOR_MEM04_PMAP_ASIDS 2048U
#define THOR_MEM04_PMAP_RAM_BYTES (64ULL << 20)
#endif
'''
(SRC/'osfmk/arm64/thor_mem04_pmap_contract.h').write_text(h)
p=SRC/'osfmk/arm64/thor_entry09_vm.inc.c';v=p.read_text();v='#include "thor_mem04_pmap_contract.h"\n'+v
# Preserve digits in labels such as TTBR0/TTBR1, in addition to hexadecimal IDs.
v=v.replace("        if(c>='A' && c<='Z')thor_mem04_grid_glyph", "        if(c>='0' && c<='9')thor_mem04_grid_glyph(x+46U+i*12U,y+4U,c-'0',fg);\n        if(c>='A' && c<='Z')thor_mem04_grid_glyph",1)
# The states currently contain letters, but support the same declared character set.
needle="        if(c>='A' && c<='Z')thor_mem04_grid_glyph(x+10U+i*12U,y+24U,c-'A'+10U,fg);"
v=v.replace(needle,"        if(c>='0' && c<='9')thor_mem04_grid_glyph(x+10U+i*12U,y+24U,c-'0',fg);\n"+needle)
start=v.index('static void __attribute__((noinline, noreturn))\nthor_vm_hw09_pre_pmap_gate')
end=v.index('\n/* Controlled EL1 TTBR0 round trip.',start)
old=v[start:end];cut=old.index('    /* Bounded 12s user recording window')
old=old[:cut]+'}\n';old=old.replace('noinline, noreturn','noinline').replace('    uint64_t freq, start, last, now, stall = 0;\n','')
code='''
/* MEM04 keeps pmap metadata separate from the earlier pure-page-table ledger.
 * No ordinary post-retirement alloc_ptpage path is enabled in this experiment. */
static volatile uint64_t gThorMem04PmapStart;
static volatile uint64_t gThorMem04PmapEnd;
static volatile uint32_t gThorMem04PmapWrites;
extern void thor_mem04_pmap_native_check(uint64_t first,uint64_t next);
extern void thor_mem04_pmap_write_guard(uint64_t first,uint64_t end,uint32_t phase);

static void __attribute__((noinline))
thor_mem04_ram_rw(uint64_t pa)
{
    uint64_t par,va=phystokv(pa);
    if((va>>48)!=0xffffULL)thor_entry09_reset();
    __asm__ volatile("at s1e1w, %1\\nisb\\nmrs %0, par_el1"
        :"=r"(par):"r"(va):"memory");
    /* Native physmap RAM is outer-shareable normal WB (FF or FE), unlike FB. */
    if((par&1ULL) || (par&0x000ffffffffff000ULL)!=(pa&~0xfffULL) ||
        (par&0x180ULL)!=0x100ULL || ((par>>56)!=0xffULL && (par>>56)!=0xfeULL))
        thor_entry09_reset();
}
static void __attribute__((noinline))
thor_mem04_protected_before(uint64_t va,uint64_t bytes,uint64_t floor)
{
    uint64_t par,pa,end_par;
    if(bytes==0 || va+bytes-1ULL<va)thor_entry09_reset();
    __asm__ volatile("at s1e1r, %1\\nisb\\nmrs %0, par_el1":"=r"(par):"r"(va):"memory");
    uint64_t last=va+bytes-1ULL;
    __asm__ volatile("at s1e1r, %1\\nisb\\nmrs %0, par_el1":"=r"(end_par):"r"(last):"memory");
    pa=(par&0x000ffffffffff000ULL)|(va&0xfffULL);
    if((par&1ULL) || (end_par&1ULL) || pa<gPhysBase || pa>=floor || bytes>floor-pa ||
        ((end_par&0x000ffffffffff000ULL)|(last&0xfffULL))!=pa+bytes-1ULL)
        thor_entry09_reset();
}

/* Called immediately BEFORE each real native dynamic metadata memset. */
void __attribute__((noinline))
thor_mem04_pmap_write_guard(uint64_t first,uint64_t end,uint32_t phase)
{
    uint64_t ttbr0,ttbr1,base=gThorMem04PmapStart,limit=gThorMem04PmapEnd;
    __asm__ volatile("mrs %0, ttbr0_el1":"=r"(ttbr0));
    __asm__ volatile("mrs %0, ttbr1_el1":"=r"(ttbr1));
    if(!kva_active || PAGE_SHIFT!=12 || PAGE_SIZE!=ARM_PGBYTES ||
        gThorGridMask!=0xfffU || base!=gThorEntry09VmReport.final_avail ||
        limit<base || limit-base!=THOR_MEM04_PMAP_TOTAL_PAGES*ARM_PGBYTES ||
        limit>avail_end || avail_end!=gPhysBase+THOR_MEM04_PMAP_RAM_BYTES ||
        (ttbr0&TTBR_BADDR_MASK)!=(invalid_ttep&TTBR_BADDR_MASK) ||
        (ttbr1&TTBR_BADDR_MASK)!=(cpu_ttep&TTBR_BADDR_MASK) ||
        first<base || end<=first || end>limit || ((first|end)&(ARM_PGBYTES-1ULL)))
        thor_entry09_reset();
    if(phase==1U) {
        if(gThorMem04PmapWrites!=0 || first!=base ||
            end!=base+THOR_MEM04_PMAP_DATA_PAGES*ARM_PGBYTES)thor_entry09_reset();
    } else if(phase==2U) {
        if(gThorMem04PmapWrites!=1U || first!=base+THOR_MEM04_PMAP_DATA_PAGES*ARM_PGBYTES ||
            end!=limit)thor_entry09_reset();
    } else thor_entry09_reset();
    for(uint64_t pa=first;pa<end;pa+=ARM_PGBYTES)thor_mem04_ram_rw(pa);
    thor_mem04_ram_rw(end-1ULL);
    gThorMem04PmapWrites|=1U<<(phase-1U);
}
static void __attribute__((noinline))
thor_mem04_pmap_enter(boot_args *args,vm_map_address_t next)
{
    DTEntry defaults=NULL;
    const void *prop=NULL;
    unsigned int size=0;
    uint64_t ttbr0,ttbr1,vbar,sp,daif,first=avail_start;
    static const char *const names[5]={"pmap-max-asids","pmap-io-ranges",
        "pmap-pv-count","pmap-kern-pv-count","pmap-kern-pv-min"};
    __asm__ volatile("mrs %0, ttbr0_el1":"=r"(ttbr0));
    __asm__ volatile("mrs %0, ttbr1_el1":"=r"(ttbr1));
    __asm__ volatile("mrs %0, vbar_el1":"=r"(vbar));
    __asm__ volatile("mrs %0, daif":"=r"(daif));
    __asm__ volatile("mov %0, sp":"=r"(sp));
    if(args!=thor_entry09_vm_args || PAGE_SHIFT!=12 || PAGE_SIZE!=ARM_PGBYTES ||
        args->memSize!=THOR_MEM04_PMAP_RAM_BYTES || mem_size!=args->memSize ||
        gPhysSize!=args->memSize || gPhysBase>~0ULL-THOR_MEM04_PMAP_RAM_BYTES ||
        avail_end!=gPhysBase+THOR_MEM04_PMAP_RAM_BYTES ||
        !kva_active || gThorGridMask!=0x7ffU || gThorMem04PmapStart ||
        gThorMem04PmapEnd || gThorMem04PmapWrites ||
        first!=gThorEntry09VmReport.final_avail || first<args->topOfKernelData ||
        first<arm_vm_kernelcache_phys_end || (first&(ARM_PGBYTES-1ULL)) ||
        first>avail_end || avail_end-first<THOR_MEM04_PMAP_TOTAL_PAGES*ARM_PGBYTES ||
        next!=ROUND_TWIG(physmap_end) || (sp>>48)!=0xffffULL ||
        (daif&0x3c0ULL)!=0x3c0ULL || vbar!=(uint64_t)(uintptr_t)&LowExceptionVectorBase ||
        (ttbr0&TTBR_BADDR_MASK)!=(invalid_ttep&TTBR_BADDR_MASK) ||
        (ttbr1&TTBR_BADDR_MASK)!=(cpu_ttep&TTBR_BADDR_MASK))thor_entry09_reset();
    if(SecureDTLookupEntry(NULL,"/defaults",&defaults)!=kSuccess || defaults==NULL)
        thor_entry09_reset();
    for(uint32_t i=0;i<5U;i++)
        if(SecureDTGetProperty(defaults,names[i],&prop,&size)==kSuccess)thor_entry09_reset();
    /* Keep live args/ADT, bootstrap pool, kernel image and current stack below slab. */
    thor_mem04_protected_before((uint64_t)(uintptr_t)args,sizeof(*args),first);
    thor_mem04_protected_before((uint64_t)(uintptr_t)args->deviceTreeP,args->deviceTreeLength,first);
    thor_mem04_protected_before((uint64_t)(uintptr_t)bootstrap_pagetables,sizeof(bootstrap_pagetables),first);
    thor_mem04_protected_before(sp,8ULL,first);
    for(uint32_t i=0;i<THOR_MEM04_PMAP_TOTAL_PAGES;i++)thor_mem04_ram_rw(first+i*ARM_PGBYTES);
    thor_mem04_ram_rw(first+THOR_MEM04_PMAP_TOTAL_PAGES*ARM_PGBYTES-1ULL);
    gThorMem04PmapStart=first;
    gThorMem04PmapEnd=first+THOR_MEM04_PMAP_TOTAL_PAGES*ARM_PGBYTES;
    thor_vm_grid_stage(11U,THOR_MEM04_COLOR_0B); /* native PMAP call is NEXT */
}
static void __attribute__((noinline,noreturn))
thor_mem04_pmap_finish(boot_args *args,vm_map_address_t next)
{
    uint64_t ttbr0,ttbr1,vbar,sp,freq,start,last,now,stall=0;
    const uint64_t leaf=ARM_PTE_TYPE_VALID|ARM_PTE_AF|ARM_PTE_SH(SH_INNER_MEMORY)|
        ARM_PTE_ATTRINDX(CACHE_ATTRINDX_WRITETHRU)|ARM_PTE_AP(AP_RWNA)|ARM_PTE_PNX|ARM_PTE_NX;
    __asm__ volatile("mrs %0, ttbr0_el1":"=r"(ttbr0));
    __asm__ volatile("mrs %0, ttbr1_el1":"=r"(ttbr1));
    __asm__ volatile("mrs %0, vbar_el1":"=r"(vbar));
    __asm__ volatile("mov %0, sp":"=r"(sp));
    if(args!=thor_entry09_vm_args || !kva_active || gThorGridMask!=0x1fffU ||
        gThorMem04PmapWrites!=3U || avail_start!=gThorMem04PmapEnd ||
        gThorMem04PmapEnd-gThorMem04PmapStart!=THOR_MEM04_PMAP_TOTAL_PAGES*ARM_PGBYTES ||
        avail_start>avail_end || avail_end!=gPhysBase+THOR_MEM04_PMAP_RAM_BYTES ||
        gThorHw07L3==NULL || (sp>>48)!=0xffffULL ||
        vbar!=(uint64_t)(uintptr_t)&LowExceptionVectorBase ||
        cpu_tte!=(tt_entry_t *)(uintptr_t)phystokv(cpu_ttep) ||
        invalid_tte!=(tt_entry_t *)(uintptr_t)phystokv(invalid_ttep) ||
        (ttbr0&TTBR_BADDR_MASK)!=(invalid_ttep&TTBR_BADDR_MASK) ||
        (ttbr1&TTBR_BADDR_MASK)!=(cpu_ttep&TTBR_BADDR_MASK) ||
        thor_vm_s1e1r_ok(gPhysBase) || thor_vm_s1e1r_ok(THOR_GRID_FB_START) ||
        !thor_vm_s1e1r_ok(sp) || !thor_vm_s1e1r_ok(vbar) ||
        !thor_vm_s1e1r_ok((uint64_t)(uintptr_t)&thor_mem04_pmap_finish))thor_entry09_reset();
    thor_mem04_pmap_native_check(gThorMem04PmapStart,next);
    for(uint32_t i=0;i<512U;i++) {
        uint64_t expected=0;
        if(i<THOR_GRID_FB_PAGES)expected=(THOR_GRID_FB_START+i*ARM_PGBYTES)|leaf;
        else if(i>=THOR_HW07_L3_START && i<THOR_HW07_L3_START+THOR_HW07_FB_PAGES)
            expected=(THOR_HW07_FB_START+(i-THOR_HW07_L3_START)*ARM_PGBYTES)|leaf;
        if(gThorHw07L3[i]!=expected)thor_entry09_reset();
    }
    for(uint32_t i=0;i<THOR_GRID_FB_PAGES;i++)
        if(!thor_hw07_writable_pa(THOR_GRID_ALIAS+i*ARM_PGBYTES,THOR_GRID_FB_START+i*ARM_PGBYTES))thor_entry09_reset();
    for(uint32_t i=0;i<THOR_HW07_FB_PAGES;i++)
        if(!thor_hw07_writable_pa(THOR_HW07_ALIAS+i*ARM_PGBYTES,THOR_HW07_FB_START+i*ARM_PGBYTES))thor_entry09_reset();
    for(uint32_t i=0;i<THOR_MEM04_PMAP_TOTAL_PAGES;i++)thor_mem04_ram_rw(gThorMem04PmapStart+i*ARM_PGBYTES);
    thor_vm_grid_stage(13U,THOR_MEM04_COLOR_0D); /* roots, metadata, aliases verified */
    /* No return: old allocator rejects kva_active and LOWGLOBAL slot2 is still FB. */
    __asm__ volatile("mrs %0, cntfrq_el0":"=r"(freq));
    if(freq!=19200000ULL)thor_entry09_reset();
    __asm__ volatile("isb\\nmrs %0, cntvct_el0":"=r"(start));last=start;
    for(uint32_t i=0;i<0x40000000U;i++) {
        __asm__ volatile("isb\\nmrs %0, cntvct_el0":"=r"(now));
        if(now==last) { if(++stall>4096ULL)break; } else stall=0;
        if(now-start>=freq*12ULL)break;last=now;
    }
    thor_entry09_reset();
}
'''
v=v[:start]+old+code+v[end:];p.write_text(v)
p=SRC/'osfmk/arm64/arm_vm_init.c';s=p.read_text();needle='\tpmap_bootstrap(dynamic_memory_begin);';assert s.count(needle)==1
s=s.replace(needle,'''#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
	thor_mem04_pmap_enter(args,dynamic_memory_begin);
#endif
	pmap_bootstrap(dynamic_memory_begin);
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
	thor_vm_grid_stage(12U,THOR_MEM04_COLOR_0C); /* actual native PMAP returned */
	thor_mem04_pmap_finish(args,dynamic_memory_begin); /* bounded and noreturn */
#endif''');p.write_text(s)
for name,phase in [('osfmk/arm/pmap/pmap_data.c',1),('osfmk/arm/pmap/pmap.c',2)]:
 p=SRC/name;s=p.read_text();needle='\tmemset((char *)phystokv(pmap_struct_start), 0, avail_start - pmap_struct_start);';assert s.count(needle)==1
 if phase==1:
  block='''#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
#if XNU_MONITOR || HAS_GUARDED_IO_FILTER || KASAN
#error MEM04 requires the reviewed native non-MONITOR pmap configuration
#endif
	_Static_assert(sizeof(pp_attr_t)==2 && sizeof(pv_entry_t *)==8, "MEM04 pmap metadata ABI");
	_Static_assert(sizeof(pt_desc_t)==64 && sizeof(ptd_info_t)==4 && PT_INDEX_MAX==4, "MEM04 PTD ABI");
	_Static_assert(MAX_L2_CLINE==6, "MEM04 PTD cache line ABI");
	extern void thor_mem04_pmap_write_guard(uint64_t,uint64_t,uint32_t);
	if(PAGE_SHIFT!=12 || mem_size!=(64ULL<<20) || pp_attr_table_size!=32768U ||
	    pv_head_size!=131072U || ptd_root_table_size!=8192U || ptd_per_page!=51U ||
	    num_ptd_pages!=2U || io_attr_table_size!=0U) {
		extern void thor_entry09_reset(void) __attribute__((noreturn));thor_entry09_reset();
	}
	thor_mem04_pmap_write_guard(pmap_struct_start,avail_start,1U);
#endif
'''
 else:
  block='''#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
#if XNU_MONITOR || HAS_GUARDED_IO_FILTER || KASAN || PMAP_CS_PPL_MONITOR
#error MEM04 requires the reviewed native non-MONITOR pmap configuration
#endif
	_Static_assert(MAX_ASIDS==2048, "MEM04 default ASID count");
	extern void thor_mem04_pmap_write_guard(uint64_t,uint64_t,uint32_t);
	if(PAGE_SHIFT!=12 || pmap_max_asids!=2048U || asid_table_size!=256U) {
		extern void thor_entry09_reset(void) __attribute__((noreturn));thor_entry09_reset();
	}
	thor_mem04_pmap_write_guard(pmap_struct_start,avail_start,2U);
#endif
'''
 s=s.replace(needle,block+needle)
 if phase==2:
  pos=s.index('\n#if XNU_MONITOR\n',s.index('pmap_bootstrap(\n'))
  # Define native postcheck after the entire bootstrap, before its following section.
  after=s.index('\n#if XNU_MONITOR\n\nstatic inline void',pos)
  check='''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
extern void thor_mem04_pmap_native_check(uint64_t first,uint64_t next);
void __attribute__((noinline))
thor_mem04_pmap_native_check(uint64_t first,uint64_t next)
{
	extern void thor_entry09_reset(void) __attribute__((noreturn));
	if(kernel_pmap->tte!=cpu_tte || kernel_pmap->ttep!=cpu_ttep ||
	    !kernel_pmap->nx_enabled || !kernel_pmap->is_64bit || kernel_pmap->type!=PMAP_TYPE_KERNEL ||
	    kernel_pmap->hw_asid!=0 || kernel_pmap->sw_asid!=0 || pmap_max_asids!=2048U ||
	    vm_first_phys!=gPhysBase || vm_last_phys!=trunc_page(avail_end) ||
	    virtual_space_start!=next || virtual_space_end!=VM_MAX_KERNEL_ADDRESS ||
	    (uint64_t)(uintptr_t)asid_bitmap!=phystokv(first+42ULL*ARM_PGBYTES) ||
	    current_thread()==THREAD_NULL || current_thread()->machine.CpuDatap==NULL)
		thor_entry09_reset();
	for(unsigned i=0;i<32U;i++)if(((volatile const uint64_t *)asid_bitmap)[i]!=~0ULL)thor_entry09_reset();
}
#endif
'''
  s=s[:after]+check+s[after:]
 p.write_text(s)
print('MEM04_BOUNDED_NATIVE_PMAP_FRONTIER_APPLIED')
