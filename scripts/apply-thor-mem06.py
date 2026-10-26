#!/usr/bin/env python3
"""Apply MEM06 only to the isolated MEM05 prepared clone and emit its patch."""
from pathlib import Path
import difflib
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work';B=R/'.cache/mem06-baseline'
paths=['osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_mem04_grid_contract.h',
    'osfmk/arm64/thor_mem05_vm.inc.c','osfmk/arm/arm_init.c','osfmk/arm/pmap/pmap.c']
for name in paths:
    p=B/name;assert not p.exists();p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((S/name).read_bytes())
def update(name,old,new,count=1):
    p=S/name;t=p.read_text();assert t.count(old)==count,(name,old,t.count(old));p.write_text(t.replace(old,new))
vm=paths[0]
update(vm,'#include "thor_mem04_grid_contract.h"','#include "thor_mem04_grid_contract.h"\n#include "thor_mem06_contract.h"')
update(vm,'#define THOR_GRID_L3_START 0U','#define THOR_GRID_L3_START 16U')
update(vm,'#define THOR_GRID_ALIAS (LOW_GLOBAL_BASE_ADDRESS + (0ULL << 12))','#define THOR_GRID_ALIAS (LOW_GLOBAL_BASE_ADDRESS + (16ULL << 12))')
update(vm,'THOR_GRID_L3_START != 0U','THOR_GRID_L3_START != 16U')
update(vm,'uint32_t fg=rgb==0x00202020U?0x00e0e0e0U:0x00101018U;','uint32_t fg=THOR_MEM06_GRID_FG;')
update(vm,'for(uint32_t dx=0;dx<THOR_GRID_TILE_WIDTH;dx++)p[dx]=rgb;',
    'for(uint32_t dx=0;dx<THOR_GRID_TILE_WIDTH;dx++)p[dx]=thor_mem06_grid_background(dx,dy,rgb);')
update(vm,'slots 0..314, no new table allocation','slots 16..330, preserving slot2 for native globals; no new table allocation')
for name in [vm,paths[2]]:
    update(name,'if(i<THOR_GRID_FB_PAGES)expected=(THOR_GRID_FB_START+i*ARM_PGBYTES)|leaf;',
        'if(i>=THOR_GRID_L3_START && i<THOR_GRID_L3_START+THOR_GRID_FB_PAGES)expected=(THOR_GRID_FB_START+(i-THOR_GRID_L3_START)*ARM_PGBYTES)|leaf;') if name==vm else update(name,
        'if (i < THOR_GRID_FB_PAGES) expected = (THOR_GRID_FB_START + i * ARM_PGBYTES) | leaf;',
        'if (i >= THOR_GRID_L3_START && i < THOR_GRID_L3_START + THOR_GRID_FB_PAGES) expected = (THOR_GRID_FB_START + (i-THOR_GRID_L3_START) * ARM_PGBYTES) | leaf;')
update(paths[1],'"L3 CALL", "VM RETURN"','"L3 CALL", "VM GLOBALS"')
update(paths[2],'void __attribute__((noinline, noreturn))\nthor_mem05_vm_returned',
    'static void thor_mem06_globals_begin(boot_args *args);\nstatic void thor_mem06_globals_finish(boot_args *args);\n\nvoid __attribute__((noinline, noreturn))\nthor_mem06_vm_returned')
update(paths[2],'/* The diagnostic LOW_GLOBAL alias remains intact; pmap_map_globals is not reached. */',
    '/* MEM06 preserves all aliases while reserving native low-global slot2. */')
update(paths[2],'    thor_vm_grid_stage(15U, THOR_MEM04_COLOR_0F);',
    '    thor_mem06_globals_begin(args);\n    pmap_map_globals();\n    thor_mem06_globals_finish(args);\n    thor_vm_grid_stage(15U, THOR_MEM04_COLOR_0F);')
update(paths[3],'thor_mem05_vm_returned','thor_mem06_vm_returned',2)
pm=paths[4]
update(pm,'pte = pa_to_pte(ml_static_vtop((vm_offset_t)&lowGlo)) | AP_RONA | ARM_PTE_NX',
    'pte = pa_to_pte(ml_static_vtop((vm_offset_t)&lowGlo)) | ARM_PTE_AP(AP_RONA) | ARM_PTE_NX')
needle='\tpte |= ARM_PTE_SH(SH_OUTER_MEMORY);\n\t*ptep = pte;'
update(pm,needle,'\tpte |= ARM_PTE_SH(SH_OUTER_MEMORY);\n#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n\textern void thor_mem06_global_write_guard(uint64_t,uint64_t);\n\tthor_mem06_global_write_guard((uint64_t)(uintptr_t)ptep,(uint64_t)pte);\n#endif\n\t*ptep = pte;')
append='''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
void thor_mem06_native_global_preflight(void);
void
thor_mem06_native_global_preflight(void)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    if (PAGE_SIZE != 4096U || ARM_PGBYTES != 4096U ||
        pmap_get_pt_ops(kernel_pmap) != &native_pt_ops ||
        pmap_get_pt_attr(kernel_pmap) != &pmap_pt_attr_4k ||
        native_pt_ops.flush_tlb_region_async != flush_mmu_tlb_region_asid_async ||
        kernel_pmap->hw_asid != 0U || kernel_pmap->type == PMAP_TYPE_NESTED)
        thor_entry09_reset();
}
#endif
'''
p=S/pm;p.write_text(p.read_text()+append)
for name in ['thor_mem06_contract.h','thor_mem06_globals.inc.c']:
    p=S/'osfmk/arm64'/name;assert not p.exists();p.write_bytes((R/'scripts'/name).read_bytes());paths.append(str(p.relative_to(S)))
update(vm,'#include "thor_mem05_vm.inc.c"','#include "thor_mem05_vm.inc.c"\n#include "thor_mem06_globals.inc.c"')
(R/'scripts/thor_mem05_vm.inc.c').write_bytes((S/paths[2]).read_bytes())
patch=''
for name in sorted(paths):
    old=(B/name).read_text() if (B/name).exists() else '';new=(S/name).read_text()
    patch+=''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+name if old else '/dev/null',tofile='b/'+name))
(R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem06-readable-globals.patch').write_text(patch)
print('MEM06_APPLIED',len(patch))
