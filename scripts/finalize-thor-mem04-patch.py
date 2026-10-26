#!/usr/bin/env python3
"""Freeze MEM04 diff against the independently cloned MEM03 prepared source."""
from pathlib import Path
import difflib
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work';B=R/'.cache/mem04-baseline'
paths=['osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/arm_vm_init.c','osfmk/arm/pmap/pmap.c','osfmk/arm/pmap/pmap_data.c','osfmk/arm64/thor_mem04_grid_contract.h','osfmk/arm64/thor_mem04_pmap_contract.h','osfmk/kern/lock_group.c']
out=''
for name in paths:
 before=(B/name).read_text() if (B/name).exists() else ''
 after=(S/name).read_text()
 out+=''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile='a/'+name if before else '/dev/null',tofile='b/'+name))
p=R/'patches/xnu/zzzzzzzzzzzzzzzzzzzzzz-thor-vm-mem04-readable-pmap-frontier.patch';p.write_text(out);print(len(out))
