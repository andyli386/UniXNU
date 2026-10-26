#!/usr/bin/env python3
"""Apply MEM08 to a private, APFS-cloned MEM07 prepared-source tree."""
from pathlib import Path
import difflib,hashlib,json
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work';B=R/'.cache/mem08-baseline'
paths=['osfmk/arm/arm_init.c','osfmk/arm64/thor_entry09_vm.inc.c',
 'osfmk/arm64/thor_entry09_early.inc.S','osfmk/arm64/thor_mem03_fb_contract.h',
 'osfmk/arm64/thor_mem04_grid_contract.h','osfmk/arm64/thor_mem07_contract.h',
 'osfmk/arm64/thor_mem07_startup.inc.c','libkern/os/log.c',
 'libkern/os/log_queue.c','osfmk/kern/printf.c','bsd/kern/subr_log.c','osfmk/arm/rtclock.c','bsd/kern/subr_log_stream.c']
assert not B.exists()
for name in paths:
 p=B/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((S/name).read_bytes())
mcpath=R.parents[2]/'artifacts/candidates/thor-20261026-vmdev-016/machinecode.json'
assert hashlib.sha256(mcpath.read_bytes()).hexdigest()=='f9258c391883905ffe6b7742299bb5cf41b2eababbb3b69986d1157634bd8b8d'
for name,expected in json.loads(mcpath.read_text())['prepared_source_sha256'].items():
 p=B/name;data=(S/name).read_bytes();assert hashlib.sha256(data).hexdigest()==expected
 p.parent.mkdir(parents=True,exist_ok=True)
 if not p.exists():p.write_bytes(data)
def update(name,old,new,count=1):
 p=S/name;t=p.read_text();assert t.count(old)==count,(name,old,t.count(old));p.write_text(t.replace(old,new))
vm='osfmk/arm64/thor_entry09_vm.inc.c'
update('osfmk/arm64/thor_mem03_fb_contract.h','0xb8195000','0xb81e1000')
update('osfmk/arm64/thor_mem03_fb_contract.h','THOR_MEM03_FB_PAGES 315','THOR_MEM03_FB_PAGES 391')
update(vm,'#define THOR_GRID_TOTAL_PIXELS (224U * 1440U)','#define THOR_GRID_TOTAL_PIXELS (278U * 1440U)')
update(vm,'#define THOR_GRID_TILE_Y0 8U','#define THOR_GRID_TILE_Y0 62U')
update(vm,'>224U','>278U',2)
update(vm,'> 224U','> 278U')
update(vm,'THOR_GRID_L3_START + THOR_GRID_FB_PAGES > 384U','THOR_GRID_L3_START + THOR_GRID_FB_PAGES > 480U',2)
update(vm,'THOR_GRID_FB_END != 0xb8195000ULL','THOR_GRID_FB_END != 0xb81e1000ULL')
update(vm,'#include "thor_mem07_contract.h"','#include "thor_mem07_contract.h"\n#include "thor_mem08_log_contract.h"')
update(vm,'#include "thor_mem07_startup.inc.c"','#include "thor_mem07_startup.inc.c"\n#include "thor_mem08_startup.inc.c"')
update('osfmk/arm64/thor_mem04_grid_contract.h','"L3 CALL", "NAT KPRINTF"','"L3 CALL", "BOOT LOG"')
p=S/'osfmk/arm64/thor_mem07_contract.h';t=p.read_text()
t=t.replace('VIEW_COUNT 7U','VIEW_COUNT 10U').replace('labels[7][16]','labels[10][16]').replace('states[7][8]','states[10][8]')
t=t.replace('"NAT KPRINTF", "VM RETURN"','"BOOT LOG", "VM RETURN"')
t=t.replace('"KPRINTF CALL", "NAT KPRINTF", "RESET NEXT"','"KPRINTF CALL", "NAT KPRINTF", "RESET NEXT",\n    "BOOT LOG", "BOOT LOG", "BOOT LOG"')
t=t.replace('"WAIT", "PASS", "CALL", "RETURN", "CALL", "PASS", "PASS"','"WAIT", "PASS", "CALL", "RETURN", "CALL", "PASS", "PASS",\n    "CALL", "RETURN", "PASS"');p.write_text(t)
p=S/'osfmk/arm64/thor_mem07_startup.inc.c';t=p.read_text()
t=t.replace('void __attribute__((noinline, noreturn))\nthor_mem07_kprintf_returned','void __attribute__((noinline))\nthor_mem07_kprintf_returned')
old='''    thor_mem07_wait(12U);
    thor_mem07_invariants(args, 4U);
    thor_mem07_view(6U);
    thor_mem07_wait(1U);
    thor_entry09_reset();
'''
assert t.count(old)==1;t=t.replace(old,'    thor_mem08_log_begin();\n    thor_mem07_view(7U);\n')
t=t.replace('    gThorMem07Phase = 4U;', '    if (PE_state.bootArgs != args || args->CommandLine[0] != 0)\n        thor_entry09_reset();\n    gThorMem07Phase = 4U;');p.write_text(t)
init='osfmk/arm/arm_init.c'
update(init,'extern void thor_mem07_kprintf_returned(boot_args *) __attribute__((noreturn));','extern void thor_mem07_kprintf_returned(boot_args *);')
update(init,'\tkprintf("kprintf initialized\\n");','\tkprintf("kprintf initialized\\n");\n#if XNU_THOR_EARLY_C\n\textern void thor_mem08_kprintf_done(boot_args *);\n\tthor_mem08_kprintf_done(args);\n\tif (serial_exists != 0U) thor_entry09_reset();\n#endif')
update(init,'\tif (PE_parse_boot_argn("serial", &serialmode, sizeof(serialmode))) {', '\tif (PE_parse_boot_argn("serial", &serialmode, sizeof(serialmode))) {\n#if XNU_THOR_EARLY_C\n\t\tthor_entry09_reset(); /* Empty canonical command line has no serial override. */\n#endif')
update(init,'\tPE_create_console();','''#if XNU_THOR_EARLY_C
	extern void thor_mem08_serial_configured(boot_args *, uint32_t, uint32_t) __attribute__((noreturn));
	thor_mem08_serial_configured(args, serialmode, serial_exists);
#endif
	PE_create_console();''')
prefix='#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n#include <arm64/thor_mem08_log_contract.h>\n#endif\n'
for name in paths[7:]:
 p=S/name;p.write_text(prefix+p.read_text())
def block(code):return '#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n'+code+'#endif\n'
log='libkern/os/log.c'
update(log,'\tif (!bsd_log_lock(safe)) {',block('\tif (thor_mem08_log_is_armed()) {\n\t\tthor_mem08_log_span_guard(&msgbufreplay, sizeof(msgbufreplay));\n\t\tthor_mem08_log_span_guard(&newlogline, sizeof(newlogline));\n\t}\n\tthor_mem08_log_message_guard(format, safe, logging, addcr, msgbufreplay, newlogline);\n')+'\tif (!bsd_log_lock(safe)) {')
update(log,'\tcounter_inc(&oslog_msgbuf_msgcount);\n}', '\tcounter_inc(&oslog_msgbuf_msgcount);\n'+block('\tthor_mem08_log_message_done();\n')+'}')
update(log,'\tcounter_inc(&oslog_p_total_msgcount);\n\n\tif (oslog == OS_LOG_DISABLED)',block('\tthor_mem08_log_dispatch_guard(oslog, fmt);\n')+'\tcounter_inc(&oslog_p_total_msgcount);\n\n\tif (oslog == OS_LOG_DISABLED)')
update(log,'\t\t_os_log_to_log_internal(sid, type, fmt, args, ts, addr, dso, driverKit);\n\t}\n}', '\t\t_os_log_to_log_internal(sid, type, fmt, args, ts, addr, dso, driverKit);\n\t}\n'+block('\tthor_mem08_log_dispatch_done();\n')+'}')
p=S/log;p.write_text(p.read_text()+'\n'+block('#include <arm64/thor_mem08_log.inc.c>\n'))
for name,filename in [('osfmk/kern/printf.c','thor_mem08_printf_guard.inc.c'),('bsd/kern/subr_log.c','thor_mem08_msgbuf_guard.inc.c'),('libkern/os/log_queue.c','thor_mem08_queue_guard.inc.c'),('osfmk/arm/rtclock.c','thor_mem08_clock_guard.inc.c'),('bsd/kern/subr_log_stream.c','thor_mem08_stream_guard.inc.c')]:
 p=S/name;p.write_text(p.read_text()+'\n'+block((R/'scripts'/filename).read_text()))
for filename in ['thor_mem08_log_contract.h','thor_mem08_startup.inc.c','thor_mem08_log.inc.c']:
 name='osfmk/arm64/'+filename;p=S/name;assert not p.exists();p.write_bytes((R/'scripts'/filename).read_bytes());paths.append(name)
patch=''
for name in paths:
 old=(B/name).read_text() if (B/name).exists() else '';new=(S/name).read_text()
 patch+=''.join(difflib.unified_diff(old.splitlines(True),new.splitlines(True),fromfile='a/'+name if old else '/dev/null',tofile='b/'+name))
(R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem08-native-log-and-shift.patch').write_text(patch)
print('MEM08_APPLIED',len(patch))
