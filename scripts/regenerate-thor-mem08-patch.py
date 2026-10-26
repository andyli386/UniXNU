#!/usr/bin/env python3
"""Rebuild observer-only TU overlays from the retained MEM07 baseline."""
from pathlib import Path
import difflib,shutil
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work';B=R/'.cache/mem08-baseline'
old=R.parents[2]/'worktrees/xnu/vm-mem07/.cache/xnu-work'
for name in ['osfmk/arm/rtclock.c','bsd/kern/subr_log_stream.c']:
 p=B/name
 if not p.exists():p.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(old/name,p)
def block(t):return '#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n'+t+'#endif\n'
prefix=block('#include <arm64/thor_mem08_log_contract.h>\n')
for name,guard in [('osfmk/kern/printf.c','thor_mem08_printf_guard.inc.c'),
 ('bsd/kern/subr_log.c','thor_mem08_msgbuf_guard.inc.c'),
 ('libkern/os/log_queue.c','thor_mem08_queue_guard.inc.c'),
 ('osfmk/arm/rtclock.c','thor_mem08_clock_guard.inc.c'),
 ('bsd/kern/subr_log_stream.c','thor_mem08_stream_guard.inc.c')]:
 (S/name).write_text(prefix+(B/name).read_text()+'\n'+block((R/'scripts'/guard).read_text()))
t=(B/'libkern/os/log.c').read_text()
def replace(a,b):
 global t
 assert t.count(a)==1,a;t=t.replace(a,b)
replace('\tif (!bsd_log_lock(safe)) {',block('\tif (thor_mem08_log_is_armed()) {\n\t\tthor_mem08_log_span_guard(&msgbufreplay, sizeof(msgbufreplay));\n\t\tthor_mem08_log_span_guard(&newlogline, sizeof(newlogline));\n\t}\n\tthor_mem08_log_message_guard(format, safe, logging, addcr, msgbufreplay, newlogline);\n')+'\tif (!bsd_log_lock(safe)) {')
replace('\tcounter_inc(&oslog_msgbuf_msgcount);\n}', '\tcounter_inc(&oslog_msgbuf_msgcount);\n'+block('\tthor_mem08_log_message_done();\n')+'}')
replace('\tcounter_inc(&oslog_p_total_msgcount);\n\n\tif (oslog == OS_LOG_DISABLED)',block('\tthor_mem08_log_dispatch_guard(oslog, fmt);\n')+'\tcounter_inc(&oslog_p_total_msgcount);\n\n\tif (oslog == OS_LOG_DISABLED)')
replace('\t\t_os_log_to_log_internal(sid, type, fmt, args, ts, addr, dso, driverKit);\n\t}\n}', '\t\t_os_log_to_log_internal(sid, type, fmt, args, ts, addr, dso, driverKit);\n\t}\n'+block('\tthor_mem08_log_dispatch_done();\n')+'}')
(S/'libkern/os/log.c').write_text(prefix+t+'\n'+block('#include <arm64/thor_mem08_log.inc.c>\n'))
newnames=['thor_mem08_log_contract.h','thor_mem08_log.inc.c','thor_mem08_startup.inc.c']
for name in newnames:shutil.copy2(R/'scripts'/name,S/'osfmk/arm64'/name)
for name in ['thor_mem07_contract.h','thor_mem07_startup.inc.c']:
 shutil.copy2(S/'osfmk/arm64'/name,R/'scripts'/name)
names={str(p.relative_to(B)) for p in B.rglob('*') if p.is_file()}
names.update('osfmk/arm64/'+n for n in newnames)
patch=''
for name in sorted(names):
 a=(B/name).read_text() if (B/name).exists() else '';b=(S/name).read_text()
 patch+=''.join(difflib.unified_diff(a.splitlines(True),b.splitlines(True),fromfile='a/'+name if a else '/dev/null',tofile='b/'+name))
(R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem08-native-log-and-shift.patch').write_text(patch)
print('MEM08_TU_OVERLAYS_AND_PATCH_READY',len(patch))
