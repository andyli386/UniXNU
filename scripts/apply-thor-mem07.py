#!/usr/bin/env python3
"""Apply a bounded natural arm_init continuation to an isolated MEM06 clone."""
from pathlib import Path
import difflib
R=Path(__file__).resolve().parents[1]
S=R/'.cache/xnu-work'
B=R/'.cache/mem07-baseline'
paths=['osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_mem04_grid_contract.h',
    'osfmk/arm64/thor_mem05_vm.inc.c','osfmk/arm/arm_init.c',
    'osfmk/arm/pmap/pmap.c','osfmk/kern/startup.c',
    'pexpert/arm/pe_serial.c','pexpert/arm/pe_kprintf.c']
assert not B.exists()
for name in paths:
    p=B/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((S/name).read_bytes())
def update(name,old,new,count=1):
    p=S/name;t=p.read_text();assert t.count(old)==count,(name,old,t.count(old));p.write_text(t.replace(old,new))
vm=paths[0]
update(vm,'#include "thor_mem06_contract.h"','#include "thor_mem06_contract.h"\n#include "thor_mem07_contract.h"')
update(vm,'    const char *label=thor_mem04_labels[slot];',
    '    const char *label=slot==15U?thor_mem07_view_labels[gThorMem07View]:thor_mem04_labels[slot];')
update(vm,'    const char *state=rgb==0x00202020U?wait:thor_mem04_states[slot];',
    '    const char *state=rgb==0x00202020U?wait:(slot==15U?thor_mem07_view_states[gThorMem07View]:thor_mem04_states[slot]);')
update(vm,'    if(slot>=16U || !gThorGridReady ||',
    '    if(slot>=16U || gThorMem07View>=THOR_MEM07_VIEW_COUNT || !gThorGridReady ||')
update(paths[1],'"L3 CALL", "VM GLOBALS"','"L3 CALL", "NAT KPRINTF"')
tail=S/paths[2];t=tail.read_text();begin=t.index('static void thor_mem06_globals_begin(')
body=t[t.index('void __attribute__((noinline, noreturn))',begin):]
body=body[:body.index('    thor_mem06_globals_begin(args);')]+'}\n'
body=body.replace('void __attribute__((noinline, noreturn))\nthor_mem06_vm_returned',
    'static void __attribute__((noinline))\nthor_mem07_vm_return_checks')
body=body.replace('uint64_t freq, start, last, now, stall = 0, ttbr0, ttbr1, vbar, sp;',
    'uint64_t ttbr0, ttbr1, vbar, sp;')
tail.write_text(t[:begin]+body)
update(vm,'#include "thor_mem06_globals.inc.c"','#include "thor_mem07_startup.inc.c"')
init=paths[3]
update(init,'extern void thor_mem06_vm_returned(boot_args *) __attribute__((noreturn));\n\tthor_mem06_vm_returned(args);',
    'extern void thor_mem07_after_vm(boot_args *);\n\tthor_mem07_after_vm(args);')
update(init,'\tPE_consistent_debug_inherit();',
    '\tPE_consistent_debug_inherit();\n#if XNU_THOR_EARLY_C\n\textern void thor_mem07_debug_returned(boot_args *);\n\tthor_mem07_debug_returned(args);\n#endif')
update(init,'\tconst unsigned int serial_exists = serial_init();',
    '\tconst unsigned int serial_exists = serial_init();\n#if XNU_THOR_EARLY_C\n\textern void thor_mem07_serial_returned(boot_args *, uint32_t);\n\tthor_mem07_serial_returned(args, serial_exists);\n#endif')
update(init,'\tkernel_startup_initialize_upto(STARTUP_SUB_KPRINTF);',
    '\tkernel_startup_initialize_upto(STARTUP_SUB_KPRINTF);\n#if XNU_THOR_EARLY_C\n\textern void thor_mem07_kprintf_returned(boot_args *) __attribute__((noreturn));\n\tthor_mem07_kprintf_returned(args);\n#endif')
pm=paths[4]
guard='#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n\textern void thor_mem06_global_write_guard(uint64_t,uint64_t);\n\tthor_mem06_global_write_guard((uint64_t)(uintptr_t)ptep,(uint64_t)pte);\n#endif\n'
update(pm,guard,'')
p=S/pm;t=p.read_text();start=t.index('\n#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\nvoid thor_mem06_native_global_preflight(void);')
assert t[start:].count('#endif')==1;p.write_text(t[:start]+'\n')
startup='''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
extern void (*thor_mem07_kprintf_callback(void))(const void *);
void thor_mem07_startup_state(uint32_t finished);
void __attribute__((noinline))
thor_mem07_startup_state(uint32_t finished)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    struct startup_entry *cur = startup_entry_cur;
    void (*expected)(const void *) = thor_mem07_kprintf_callback();
    if (finished > 1U || startup_debug != STARTUP_DEBUG_NONE ||
        startup_phase != (finished ? STARTUP_SUB_KPRINTF : STARTUP_SUB_LOCKS) ||
        startup_entries_end - startup_entries <= 0 ||
        startup_entries_end - startup_entries > 4096 ||
        cur < startup_entries || cur > startup_entries_end) thor_entry09_reset();
    if (finished) {
        if (cur == startup_entries || (cur-1)->subsystem != STARTUP_SUB_KPRINTF ||
            (cur-1)->rank != STARTUP_RANK_FIRST || (cur-1)->func != expected ||
            (cur-1)->arg != NULL ||
            (cur < startup_entries_end && cur->subsystem <= STARTUP_SUB_KPRINTF))
            thor_entry09_reset();
    } else {
        if (cur == startup_entries_end || cur->subsystem != STARTUP_SUB_KPRINTF ||
            cur->rank != STARTUP_RANK_FIRST || cur->func != expected || cur->arg != NULL ||
            (cur+1 < startup_entries_end && (cur+1)->subsystem <= STARTUP_SUB_KPRINTF))
            thor_entry09_reset();
    }
}
#endif
'''
serial='''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
void thor_mem07_serial_state(uint32_t initialized);
void __attribute__((noinline))
thor_mem07_serial_state(uint32_t initialized)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    if (initialized > 1U || gPESF != NULL || uart_initted != (bool)initialized ||
        pe_arm_get_soc_base_phys() != 0) thor_entry09_reset();
}
#endif
'''
kprintf='''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
void (*thor_mem07_kprintf_callback(void))(const void *);
void (*thor_mem07_kprintf_callback(void))(const void *)
{
    return (void (*)(const void *))PE_init_kprintf;
}
void thor_mem07_kprintf_state(uint32_t initialized);
void __attribute__((noinline))
thor_mem07_kprintf_state(uint32_t initialized)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    if (initialized > 1U || !disable_serial_output || !disable_kprintf_output ||
        boot_progress_active() || PE_state.initialized != TRUE ||
        (initialized ? PE_kputc != console_write_unbuffered : PE_kputc != NULL))
        thor_entry09_reset();
}
#endif
'''
for name,text in [(paths[5],startup),(paths[6],serial),(paths[7],kprintf)]:
    p=S/name;p.write_text(p.read_text()+text)
for name in ['thor_mem07_contract.h','thor_mem07_startup.inc.c']:
    p=S/'osfmk/arm64'/name;assert not p.exists();p.write_bytes((R/'scripts'/name).read_bytes());paths.append(str(p.relative_to(S)))
patch=''
for name in sorted(paths):
    old=(B/name).read_text() if (B/name).exists() else '';new=(S/name).read_text()
    patch+=''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+name if old else '/dev/null',tofile='b/'+name))
(R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem07-natural-kprintf.patch').write_text(patch)
print('MEM07_APPLIED',len(patch))
