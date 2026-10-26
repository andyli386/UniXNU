#!/usr/bin/env python3
"""Close MEM08 argument guards and preserve complete frozen source baseline."""
from pathlib import Path
import hashlib,json,difflib
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work';B=R/'.cache/mem08-baseline'
P=R.parents[2];old=P/'worktrees/xnu/vm-mem07/.cache/xnu-work'
mcpath=P/'artifacts/candidates/thor-20261026-vmdev-016/machinecode.json'
assert hashlib.sha256(mcpath.read_bytes()).hexdigest()=='f9258c391883905ffe6b7742299bb5cf41b2eababbb3b69986d1157634bd8b8d'
mc=json.loads(mcpath.read_text())
for name,expected in mc['prepared_source_sha256'].items():
 data=(old/name).read_bytes();assert hashlib.sha256(data).hexdigest()==expected
 dest=B/name;dest.parent.mkdir(parents=True,exist_ok=True)
 if dest.exists():assert dest.read_bytes()==data
 else:dest.write_bytes(data)
def update(name,a,b):
 p=S/name;t=p.read_text();assert t.count(a)==1,(name,a);p.write_text(t.replace(a,b))
for name in ['thor_mem08_startup.inc.c','thor_mem08_log_contract.h','thor_mem08_log.inc.c']:
 (S/'osfmk/arm64'/name).write_bytes((R/'scripts'/name).read_bytes())
update('osfmk/arm64/thor_mem07_startup.inc.c','    gThorMem07Phase = 4U;',
 '    if (PE_state.bootArgs != args || args->CommandLine[0] != 0)\n        thor_entry09_reset();\n    gThorMem07Phase = 4U;')
update('osfmk/arm/arm_init.c','\tthor_mem08_kprintf_done(args);\n#endif',
 '\tthor_mem08_kprintf_done(args);\n\tif (serial_exists != 0U) thor_entry09_reset();\n#endif')
update('osfmk/arm/arm_init.c','\tif (PE_parse_boot_argn("serial", &serialmode, sizeof(serialmode))) {',
 '\tif (PE_parse_boot_argn("serial", &serialmode, sizeof(serialmode))) {\n#if XNU_THOR_EARLY_C\n\t\tthor_entry09_reset(); /* Empty canonical command line has no serial override. */\n#endif')
names={str(p.relative_to(B)) for p in B.rglob('*') if p.is_file()}
names.update('osfmk/arm64/'+n for n in ['thor_mem08_startup.inc.c','thor_mem08_log_contract.h','thor_mem08_log.inc.c'])
patch=''
for name in sorted(names):
 a=(B/name).read_text() if (B/name).exists() else '';b=(S/name).read_text()
 patch+=''.join(difflib.unified_diff(a.splitlines(True),b.splitlines(True),fromfile='a/'+name if a else '/dev/null',tofile='b/'+name))
(R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem08-native-log-and-shift.patch').write_text(patch)
inventory={str(p.relative_to(B)):hashlib.sha256(p.read_bytes()).hexdigest() for p in B.rglob('*') if p.is_file()}
print(json.dumps({'baseline':inventory,'patch_bytes':len(patch)},indent=2))
