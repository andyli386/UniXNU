#!/usr/bin/env python3
"""Add post-pmap budgeting to an isolated exact MEM04 prepared clone."""
from pathlib import Path
import difflib
R = Path(__file__).resolve().parents[1]
S = R / '.cache/xnu-work'
B = R / '.cache/mem05-baseline'
def update(name, old, new, count=1):
    p = S / name
    text = p.read_text()
    assert text.count(old) == count, (name, old[:90], text.count(old))
    p.write_text(text.replace(old, new))
for name in ['thor_mem05_vm_contract.h', 'thor_mem05_vm.inc.c']:
    dst = S / 'osfmk/arm64' / name
    assert not dst.exists()
    dst.write_bytes((R / 'scripts' / name).read_bytes())
vm = 'osfmk/arm64/thor_entry09_vm.inc.c'
update(vm, 'static void\nthor_entry09_vm_allocate(boolean_t map_static)',
    'static void thor_mem05_vm_allocate(boolean_t map_static);\n\nstatic void\nthor_entry09_vm_allocate(boolean_t map_static)')
update(vm, '    uint64_t first = gThorEntry09VmReport.first;\n    uint64_t limit',
    '    if (kva_active) { thor_mem05_vm_allocate(map_static); return; }\n    uint64_t first = gThorEntry09VmReport.first;\n    uint64_t limit')
update(vm, 'static void __attribute__((noinline,noreturn))\nthor_mem04_pmap_finish',
    'static void __attribute__((noinline))\nthor_mem04_pmap_finish')
p = S / vm; text = p.read_text()
start = text.index('    /* No return: old allocator rejects kva_active and LOWGLOBAL slot2 is still FB. */')
end = text.index('\n}\n', start)
text = text[:start] + text[end:]
text += '\n#include "thor_mem05_vm.inc.c"\n'
p.write_text(text)
arm = 'osfmk/arm64/arm_vm_init.c'
update(arm, 'thor_mem04_pmap_finish(args,dynamic_memory_begin); /* bounded and noreturn */',
    'thor_mem04_pmap_finish(args,dynamic_memory_begin); /* all MEM04 guards retained */\n\tthor_mem05_vm_enter(args,dynamic_memory_begin);')
update(arm, '\t\t\tbzero(ptp, ARM_PGBYTES);\n\t\t\tpmap_init_pte_page',
    '#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n\t\t\tthor_mem05_l3_before((uint64_t)(uintptr_t)ptp,va_l2,cpu_l2_tte);\n#endif\n\t\t\tbzero(ptp, ARM_PGBYTES);\n\t\t\tpmap_init_pte_page', 2)
update(arm, '\t\t\t*cpu_l2_tte = (pa_to_tte(ptp_phys)) | ARM_TTE_TYPE_TABLE | ARM_TTE_VALID | ARM_DYNAMIC_TABLE_XN;\n',
    '\t\t\t*cpu_l2_tte = (pa_to_tte(ptp_phys)) | ARM_TTE_TYPE_TABLE | ARM_TTE_VALID | ARM_DYNAMIC_TABLE_XN;\n#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n\t\t\tthor_mem05_l3_after((uint64_t)(uintptr_t)ptp,va_l2,cpu_l2_tte);\n#endif\n', 2)
update('osfmk/arm/arm_init.c', '\tarm_vm_init(xmaxmem, args);\n',
    '\tarm_vm_init(xmaxmem, args);\n#if XNU_THOR_EARLY_C\n\textern void thor_mem05_vm_returned(boot_args *) __attribute__((noreturn));\n\tthor_mem05_vm_returned(args);\n#endif\n')
update('osfmk/arm64/thor_mem04_grid_contract.h', '"PMAP GUARD", "RESERVED", "RESERVED"',
    '"PMAP GUARD", "L3 CALL", "VM RETURN"')
update('osfmk/arm64/thor_mem04_grid_contract.h', '"RETURN", "PASS", "WAIT", "WAIT"',
    '"RETURN", "PASS", "CALL", "PASS"')
data = 'osfmk/arm/pmap/pmap_data.c'
update(data, '\tassert(ptd_per_page != 0);\n',
    '\tassert(ptd_per_page != 0);\n#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n\textern void thor_mem05_ptd_guard(uint32_t,uint64_t);\n\tthor_mem05_ptd_guard(ptd_free_count,(uint64_t)(uintptr_t)ptd_free_list);\n#endif\n')
p = S / data
p.write_text(p.read_text() + '''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
uint32_t thor_mem05_ptd_remaining(void);
uint32_t
thor_mem05_ptd_remaining(void)
{
    return ptd_free_count;
}
#endif
''')
p = S / 'osfmk/arm/pmap/pmap.c'
assert not (B / 'osfmk/arm/pmap/pmap.c').exists()
(B / 'osfmk/arm/pmap/pmap.c').write_bytes(p.read_bytes())
p.write_text(p.read_text() + '''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
void thor_mem05_pmap_page_check(uint64_t ptp,uint64_t va);
void
thor_mem05_pmap_page_check(uint64_t ptp,uint64_t va)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    pv_entry_t **pvh = pai_to_pvh(pa_index(ml_static_vtop((vm_offset_t)ptp)));
    if (!pvh_test_type(pvh,PVH_TYPE_PTDP)) thor_entry09_reset();
    pt_desc_t *ptdp = pvh_ptd(pvh);
    const unsigned i = ptd_get_index(ptdp,(pt_entry_t *)(uintptr_t)ptp);
    if (ptdp->pmap != kernel_pmap || i >= PT_INDEX_MAX ||
        ptdp->va[i] != (va & ~ARM_TT_L2_OFFMASK)) thor_entry09_reset();
}
#endif
''')
paths = [str(p.relative_to(B)) for p in B.rglob('*') if p.is_file()]
paths += ['osfmk/arm64/thor_mem05_vm_contract.h', 'osfmk/arm64/thor_mem05_vm.inc.c']
out = ''
for name in sorted(paths):
    before = (B/name).read_text() if (B/name).exists() else ''
    after = (S/name).read_text()
    out += ''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),
        fromfile='a/'+name if before else '/dev/null',tofile='b/'+name))
patch = R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem05-post-pmap-l3.patch'
patch.write_text(out)
print('MEM05_POST_PMAP_AND_VM_RETURN_GUARDS_APPLIED',len(out))
