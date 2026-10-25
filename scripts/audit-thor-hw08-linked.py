#!/usr/bin/env python3
"""HW08 linked ARM64 proof: real XNU native retirement, no low-VA diagnostics."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
from collections import deque

def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1048576),b""):
            h.update(b)
    return h.hexdigest()

def disasm(path,symbol):
    p=subprocess.run(["xcrun","llvm-objdump","--macho",
         "--section=__TEXT_EXEC,__text","--dis-symname",symbol,str(path)],
         capture_output=True,text=True,timeout=90)
    if p.returncode:
        raise RuntimeError("objdump "+symbol+": "+p.stderr[-1500:])
    lines=[]
    for line in p.stdout.splitlines():
        m=re.match(r"^([a-f0-9]{16}):\s+(?:[a-f0-9]{2}\s+){4}\s*(.*?)\s*$",line)
        if m:
            lines.append((int(m.group(1),16),m.group(2)))
    if not lines:
        raise RuntimeError("no machine instructions for "+symbol)
    return lines

def invoke(asm,name):
    return re.search(r"\bbl\s+_"+re.escape(name)+r"\b",asm) is not None

def stage_walk(arm):
    rows=[asm for _,asm in arm]
    def exactly_one(name):
        indexes=[i for i,s in enumerate(rows) if invoke(s,name)]
        if len(indexes)!=1:
            raise ValueError("arm_vm_init expected one "+name+": "+str(indexes))
        return indexes[0]
    order=[
      "thor_entry09_vm_finish","set_mmu_ttb_alternate",
      "thor_entry10_post_ttbr1","thor_vm_pre_ttbr0_retire_probe",
      "thor_vm_ttbr0_ready_gate","thor_vm_hw07_fb_prepare",
      "set_mmu_ttb","thor_vm_hw07_high_marker",
      "thor_vm_hw08_post_retire_gate"]
    positions=[exactly_one(k) for k in order]
    if positions!=sorted(positions):
        raise ValueError("native XNU call order drift")
    if any(invoke(s,"thor_vm_ttbr0_roundtrip_gate") for s in rows):
        raise ValueError("HW07 returning path still in native flow")
    head,retire,magenta,gate=(
      positions[5],positions[6],positions[7],positions[8])
    interval=rows[retire:gate+1]
    if any(s.startswith(("b ","b.","cbz","cbnz","tbz","tbnz")) for s in interval):
        raise ValueError("unexpected branch in native critical retirement interval")
    if sum("tlbi" in x and "vmalle1is" in x for x in interval)!=1:
        raise ValueError("native TTBR0 retirement lacks inlined real TLBI")
    if not ("tlbi" in rows[retire+1] and
            "dsb" in rows[retire+2] and "ish" in rows[retire+2] and
            "isb" in rows[retire+3] and magenta==retire+4):
        raise ValueError("missing immediate TLBI/DSB/ISB then high marker")
    after=rows[magenta+1:gate]
    if not any(re.search(r"\bmov\s+w\d+,\s*#0x1\b",s) for s in after):
        raise ValueError("missing kva_active TRUE immediate")
    if not any(re.search(r"\bstr\s+w\d+,\s*\[x\d+",s) for s in after):
        raise ValueError("missing actual kva_active high-global store")
    if sum(invoke(s,"phystokv") for s in after)!=2:
        raise ValueError("native cpu_tte and invalid_tte high rebinding missing")
    if sum(re.search(r"\bstr\s+x0,\s*\[x\d+",s) is not None for s in after)!=2:
        raise ValueError("native high pointer stores missing")
    if any(invoke(s,n) for s in interval for n in
           ["thor_entry09_mark","thor_entry09_stop","thor_entry09_fail"]):
        raise ValueError("low framebuffer path in native retired interval")
    return {
      "arm_vm_init_order":order,"instruction_indices":positions,
      "critical_interval_addresses":[hex(arm[retire][0]),hex(arm[gate][0])],
      "native_ttbr0_setter_reached":True,
      "inlined_vmalle1is_followed_dsb_ish_and_isb":True,
      "magenta_high_alias_before_kva_active":True,
      "kva_active_true_and_two_high_pointer_stores":True,
      "hw08_gate_called_after_native_pointer_rebase":True,
      "no_low_fb_calls_before_gate":True
    }

def successors(rows):
    index={addr:i for i,(addr,_) in enumerate(rows)}
    edges={}
    for i,(addr,asm) in enumerate(rows):
        op=asm.split()[0] if asm else ""
        branch=op.startswith(("b.","cbz","cbnz","tbz","tbnz")) or op=="b"
        target=re.findall(r"0x[0-9a-f]{8,16}",asm)
        if branch and target:
            dest=int(target[-1],16)
            if dest not in index:
                raise ValueError("CFG escapes "+hex(addr)+": "+asm)
            nxt=[index[dest]]
            if op!="b" and i+1<len(rows):nxt.append(i+1)
            edges[i]=nxt
        elif op=="ret" or i==len(rows)-1:
            edges[i]=[]
        else:
            edges[i]=[i+1]
    return edges

def check_post_gate(rows):
    edges=successors(rows)
    seen=set()
    q=deque([(0,0,0,False)])
    max_read=0
    marker_states=set()
    reset_reached=0
    while q:
        idx,reads,writes,marked=q.popleft()
        state=(idx,reads,writes,marked)
        if state in seen:continue
        seen.add(state)
        if len(seen)>8192:
            raise ValueError("unexpected HW08 CFG state explosion")
        addr,asm=rows[idx]
        if invoke(asm,"thor_vm_s1e1r_ok"):
            reads+=1
        if invoke(asm,"thor_hw07_writable_pa"):
            writes+=1
        if reads>8 or writes>2:
            raise ValueError("unexpected HW08 translation calls")
        if invoke(asm,"thor_hw08_post_retire_marker"):
            if (reads,writes,marked)!=(8,2,False):
                raise ValueError("yellow marker before verified eight probes and two writable aliases")
            marked=True
            marker_states.add((reads,writes))
        for unsafe in ("thor_entry09_mark","thor_entry09_stop","thor_entry09_fail",
                       "thor_vm_hw07_fb_remove","set_mmu_ttb"):
            if invoke(asm,unsafe):
                raise ValueError("low display / old TTBR0 restore while invalid: "+unsafe)
        if invoke(asm,"thor_entry09_reset"):
            reset_reached+=1
            continue
        if "ret"==asm.split()[0]:
            raise ValueError("post-retire gate must not return to pmap")
        for nxt in edges[idx]:
            q.append((nxt,reads,writes,marked))
    if marker_states!={(8,2)} or not reset_reached:
        raise ValueError("no bounded success+reset gate")
    return {"explored_cfg_states":len(seen),"marker_after_probes":[8,2],
        "high_only_reset_paths":reset_reached,"returns_to_pmap":False,
        "low_framebuffer_unreachable_after_native_retire":True,
        "no_restore_before_PSCI":True}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--kernel",type=Path,required=True)
    ap.add_argument("--out",type=Path,required=True)
    args=ap.parse_args()
    k=args.kernel.resolve()
    out=args.out.resolve()
    if not k.is_file() or out.exists():raise RuntimeError("kernel missing or receipt already exists")
    syms=[
      "_arm_vm_init","_set_mmu_ttb","_thor_vm_hw07_fb_prepare",
      "_thor_vm_hw07_high_marker","_thor_vm_hw08_post_retire_gate",
      "_thor_hw08_post_retire_marker","_thor_vm_s1e1r_ok",
      "_thor_hw07_writable_pa","_thor_entry09_reset"]
    dis={s:disasm(k,s) for s in syms}
    ordered=stage_walk(dis["_arm_vm_init"])
    gate=check_post_gate(dis["_thor_vm_hw08_post_retire_gate"])
    setter=[a for _,a in dis["_set_mmu_ttb"]]
    if not (sum("msr" in s and "TTBR0_EL1" in s for s in setter)==1 and
            any("dsb" in s for s in setter) and any("isb" in s for s in setter)):
        raise ValueError("real TTBR0 setter implementation invalid")
    marker=[a for _,a in dis["_thor_hw08_post_retire_marker"]]
    if not (sum(re.search(r"\bstr\s+w\d+",s) is not None for s in marker)==1
            and any("#0xffff00" in s for s in marker)
            and any("dc" in s and "cvac" in s for s in marker)
            and any("dsb" in s and "sy" in s for s in marker)
            and any(invoke(s,"thor_entry09_reset") for s in marker)
            and not any(invoke(s,x) for s in marker
                        for x in ("thor_entry09_mark","thor_entry09_stop","thor_entry09_fail"))):
        raise ValueError("HW08 yellow high alias marker lacks safe store/clean/reset")
    native=dis["_arm_vm_init"]
    # Mutation check: unsafe low FB call instead of high alias must be rejected.
    mutant=[(a,re.sub(r"_thor_vm_hw07_high_marker\b","_thor_entry09_mark",s)) for a,s in native]
    try:stage_walk(mutant)
    except ValueError:reject_low=True
    else:raise ValueError("fault injection did not reject unsafe low marker")
    # Mutation check: missing native TLBI must be rejected.
    mutant2=[(a,re.sub(r"\btlbi\s+vmalle1is\b","nop",s)) for a,s in native]
    try:stage_walk(mutant2)
    except ValueError:reject_tlbi=True
    else:raise ValueError("fault injection did not reject missing native TLBI")
    # Mutation check: low FB in post-retire gate must fail closure.
    pg=dis["_thor_vm_hw08_post_retire_gate"]
    mutant3=[(a,re.sub(r"_thor_hw08_post_retire_marker\b","_thor_entry09_mark",s)) for a,s in pg]
    try:check_post_gate(mutant3)
    except ValueError:reject_yellow=True
    else:raise ValueError("fault injection did not reject unsafe yellow replacement")
    report={
      "schema":"thor-hw08-linked-native-ttbr0-retirement-v1",
      "created_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
      "result":"PASS_COMPILED_HW08_NATIVE_TTBR0_RETIRE_KVA_REBIND_HIGH_ONLY_DUAL_MARKER_RESET",
      "kernel_sha256":sha(k),
      "native_arm_vm_init":ordered,"post_retirement_gate":gate,
      "real_msr_ttbr0_in_setter":True,
      "real_inlined_vmalle1is":True,
      "low_fb_forbidden_after_retire":True,
      "color_markers":{"magenta":"0x00ff00ff","yellow":"0x00ffff00",
          "yellow_only_after_kva_active_and_pointer_fix":True,
          "white_after_old_root_restore":False},
      "no_native_vm_completion":True,
      "no_pmap_bootstrap":True,
      "full_arm_vm_init_returned":False,
      "no_prior_ttbr0_restoration_before_reset":True,
      "fault_injection_rejected":{"low_fb_first_marker":reject_low,
          "missing_native_tlbi":reject_tlbi,
          "unsafe_low_second_marker":reject_yellow},
      "hardware_tested":False,"phone_actions":0}
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x") as f:json.dump(report,f,indent=2);f.write("\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    main()
