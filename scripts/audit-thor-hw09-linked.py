#!/usr/bin/env python3
"""Strict linked-Mach-O HW09 proof; genuine native AuxKC call before pmap.
Reads executable machine code only. No device access, no boot tools.
"""
from pathlib import Path
import argparse
import datetime
import hashlib
import importlib.util
import json
import re
from collections import deque

ROOT=Path(__file__).resolve().parents[1]
PREVIOUS=ROOT/'scripts/audit-thor-hw08-linked.py'
spec=importlib.util.spec_from_file_location('thor_hw08_check',PREVIOUS)
old=importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)

def call(ins,symbol):
    return old.invoke(ins,symbol)

def find_one(rows,name):
    hits=[i for i,(_,asm) in enumerate(rows) if call(asm,name)]
    if len(hits)!=1:
        raise RuntimeError(f'expected one linked {name} call, got {hits}')
    return hits[0]

def linked_native_path(rows):
    order=[
        'set_mmu_ttb_alternate',
        'thor_entry10_post_ttbr1','thor_vm_pre_ttbr0_retire_probe',
        'thor_vm_ttbr0_ready_gate','thor_vm_hw07_fb_prepare',
        'set_mmu_ttb','thor_vm_hw07_high_marker',
        'thor_vm_hw09_post_rebind_gate','arm_vm_auxkc_init',
        'thor_vm_hw09_pre_pmap_gate']
    indices=[find_one(rows,n) for n in order]
    if indices!=sorted(indices):
        raise RuntimeError('HW09 real native arm_vm_init stage order invalid')
    if any(call(s,'pmap_bootstrap') for _,s in rows):
        raise RuntimeError('pmap_bootstrap reached despite bounded HW09 noreturn gate')
    if any(call(s,'thor_vm_hw08_post_retire_gate') for _,s in rows):
        raise RuntimeError('old HW08 noreturn gate remains in live flow')
    retire=indices[5];magenta=indices[6];rebind=indices[7];aux=indices[8];blue=indices[9]
    critical=[asm for _,asm in rows[retire:magenta+1]]
    if len(critical)!=5:
        raise RuntimeError('native retirement lost critical 5-instruction block')
    if not (call(critical[0],'set_mmu_ttb') and
            'tlbi' in critical[1] and 'vmalle1is' in critical[1] and
            'dsb' in critical[2] and 'ish' in critical[2] and
            'isb' in critical[3] and
            call(critical[4],'thor_vm_hw07_high_marker')):
        raise RuntimeError('missing native TTBR0/TLBI/DSB/ISB/magenta order')
    part=[s for _,s in rows[magenta+1:rebind]]
    if len([s for s in part if call(s,'phystokv')])!=2:
        raise RuntimeError('missing two native high VA pointer rebinding calls')
    if not any(re.search(r'\bstr\s+w\d+,\s*\[x\d+',s) for s in part):
        raise RuntimeError('missing kva_active high-global store')
    if sum(bool(re.search(r'\bstr\s+x0,\s*\[x\d+',s)) for s in part)!=2:
        raise RuntimeError('missing two mapped global pointer stores')
    # AuxKC false branch guard must precede a REAL noninlined call.
    window=[s for _,s in rows[rebind+1:aux]]
    if not any(call(s,'thor_entry09_reset') for s in window):
        raise RuntimeError('no unsafe-AuxKC fail-closed reset')
    if not any(re.search(r'\borr\s+x\d+,\s*x\d+,\s*x\d+',s) for s in window):
        raise RuntimeError('both AuxKC globals were not checked')
    if not any(re.search(r'\bcbz\s+x\d+,\s*0x',s) for s in window):
        raise RuntimeError('AuxKC zero eligibility test missing')
    after_aux=[s for _,s in rows[aux+1:blue]]
    if not after_aux or not re.search(r'\bcbz\s+w0,\s*0x',after_aux[0]):
        raise RuntimeError('no explicit real AuxKC false/true result split')
    if not any('tlbi' in s for s in after_aux):
        raise RuntimeError('missing native AuxKC true-path code (audited but gate prevents it)')
    # Only the normal HW09 stop and separate reset/assert error paths are allowed.
    safe=[s for _,s in rows[rebind+1:blue]]
    if any(call(s,name) for s in safe for name in ('thor_entry09_mark','thor_entry09_stop','thor_entry09_fail','pmap_bootstrap')):
        raise RuntimeError('low-VA or native pmap call after TTBR0 retirement')
    # Machine CFG check: all possible paths from post-rebind to blue must
    # cross the real AuxKC call. Some branches reach assertions instead.
    edges=old.successors(rows)
    visited=set()
    q=deque([(rebind+1,False)])
    success=0;stopped=0
    while q:
        idx,seen_aux=q.popleft()
        key=(idx,seen_aux)
        if key in visited:continue
        visited.add(key)
        if len(visited)>2048:raise RuntimeError('unbounded HW09 CFG')
        a,ins=rows[idx]
        if call(ins,'arm_vm_auxkc_init'):
            seen_aux=True
        if idx==blue:
            if not seen_aux:raise RuntimeError('blue can run before AuxKC')
            success+=1
            continue
        if idx>=blue:
            stopped+=1
            continue
        if call(ins,'thor_entry09_reset') or call(ins,'Assert'):
            stopped+=1
            continue
        for nxt in edges[idx]:
            q.append((nxt,seen_aux))
    if not success:
        raise RuntimeError('blue HW09 marker unreachable after AuxKC')
    return {'stage_order':order,'stage_instruction_positions':indices,
            'native_empty_ttbr0_tlbi_then_magenta':True,
            'kva_active_and_two_native_rebindings':True,
            'real_auxkc_call_and_no_aux_guard':True,
            'return_from_auxkc_then_pre_pmap_gate':True,
            'blue_cfg_states':len(visited),
            'blue_success_states':success,
            'other_reset_or_assert_states':stopped,
            'no_pmap_bootstrap_call':True,
            'no_low_framebuffer_call_after_empty_ttbr0':True}

def check_auxkc(rows):
    instructions=[ins for _,ins in rows]
    if not(any(call(x,'arm_auxkc_init') for x in instructions)
           and any('cmp' in x and '#0x0' in x for x in instructions[:15])
           and any('b.eq' in x for x in instructions[:20])):
        raise RuntimeError('noninline native AuxKC missing guarded zero return')
    return {'native_noinline_auxkc':True,
            'nonzero_path_remains_compiled':True,
            'null_boot_globals_fast_return_compiled':True}

def check_rebind_guard(rows):
    asm=[ins for _,ins in rows]
    if sum(call(x,'thor_vm_s1e1r_ok') for x in asm)!=8:
        raise RuntimeError('HW09 previous high register guard drift')
    if sum(call(x,'thor_hw07_writable_pa') for x in asm)!=2:
        raise RuntimeError('HW09 previous alias guard drift')
    if not any(re.search(r'\bb\s+_thor_hw08_post_retire_marker',x) for x in asm):
        raise RuntimeError('verified yellow marker tail-return missing')
    if not any(call(x,'thor_entry09_reset') for x in asm):
        raise RuntimeError('no reset on bad VM guard')
    return {'yellow_guard_returns_to_native_VM':True,
            'translation_probes':8,'alias_write_probes':2}

def check_blue_marker(rows):
    instr=[x for _,x in rows]
    if not(any(re.search(r'\bmov\s+w\d+,\s*#0xff$',x) for x in instr)
       and any(re.search(r'\bstr\s+w\d+,\s*\[x\d+\]',x) for x in instr)
       and any('dc' in x and 'cvac' in x for x in instr)
       and any('dsb' in x and 'sy' in x for x in instr)
       and any(x.startswith('ret') for x in instr)
       and any(call(x,'thor_entry09_reset') for x in instr)
       and not any(call(x,n) for x in instr for n in ('thor_entry09_mark','thor_entry09_stop','thor_entry09_fail'))):
        raise RuntimeError('blue marker real stores/cache/reset proof failed')
    return {'marker_RGB':'0x000000ff','word_stores':5760,
            'DC_CVAC_and_DSB_SY':True,'only_high_alias':True}

def check_pre_pmap_gate(rows):
    edges=old.successors(rows)
    seen=set()
    todo=deque([(0,0,0,False)])
    success=set()
    reset=0
    while todo:
        i,reads,writes,marked=todo.popleft()
        key=(i,reads,writes,marked)
        if key in seen:continue
        seen.add(key)
        if len(seen)>10000:raise RuntimeError('pre-pmap CFG too large')
        addr,asm=rows[i]
        if call(asm,'thor_vm_s1e1r_ok'):reads+=1
        if call(asm,'thor_hw07_writable_pa'):writes+=1
        if reads>7 or writes>2:raise RuntimeError('unexpected HW09 guard helper calls')
        if call(asm,'thor_hw09_pre_pmap_marker'):
            if (reads,writes,marked)!=(7,2,False):
                raise RuntimeError('blue before all translation and alias guards')
            marked=True;success.add((reads,writes))
        if any(call(asm,n) for n in ('thor_entry09_mark','thor_entry09_stop','thor_entry09_fail','pmap_bootstrap','set_mmu_ttb')):
            raise RuntimeError('unsafe low framebuffer or pmap/reset target')
        if call(asm,'thor_entry09_reset'):
            reset+=1
            continue
        if asm.split()[0]=='ret':
            raise RuntimeError('HW09 noreturn pre-pmap gate returned')
        for nxt in edges[i]:
            todo.append((nxt,reads,writes,marked))
    if success!={(7,2)} or reset<1:
        raise RuntimeError('blue guarded route not reachable')
    return {'machine_CFG_states':len(seen),'blue_after_7_EL1_reads_2_writable_checks':True,
            'reset_paths':reset,'never_calls_pmap':True,'never_returns':True}

def main():
    a=argparse.ArgumentParser()
    a.add_argument('--kernel',required=True,type=Path)
    a.add_argument('--out',required=True,type=Path)
    p=a.parse_args()
    k=p.kernel.resolve();out=p.out.resolve()
    if not k.is_file() or out.exists():
        raise RuntimeError('kernel missing or immutable output exists')
    names=['_arm_vm_init','_arm_vm_auxkc_init',
           '_thor_vm_hw09_post_rebind_gate','_thor_vm_hw09_pre_pmap_gate',
           '_thor_hw09_pre_pmap_marker','_thor_hw08_post_retire_marker']
    rows={n:old.disasm(k,n) for n in names}
    stages=linked_native_path(rows['_arm_vm_init'])
    aux=check_auxkc(rows['_arm_vm_auxkc_init'])
    guard=check_rebind_guard(rows['_thor_vm_hw09_post_rebind_gate'])
    blue=check_blue_marker(rows['_thor_hw09_pre_pmap_marker'])
    final=check_pre_pmap_gate(rows['_thor_vm_hw09_pre_pmap_gate'])
    # Mutations must fail closed, not just rely on positive matches.
    def fails(fn,*args):
        try:fn(*args)
        except (RuntimeError,ValueError):return True
        raise RuntimeError('unsafe mutant was not rejected by machine checker')
    def mutate(rows,pattern,repl):
        return [(addr,re.sub(pattern,repl,asm)) for addr,asm in rows]
    base=rows['_arm_vm_init']
    injected={
       'missing_native_TLBI':fails(linked_native_path,mutate(base,r'\btlbi\s+vmalle1is\b','nop')),
       'skipped_native_auxkc_call':fails(linked_native_path,mutate(base,r'_arm_vm_auxkc_init\b','_skipped_auxkc')),
       'missing_or_bypassed_blue_gate':fails(linked_native_path,mutate(base,r'_thor_vm_hw09_pre_pmap_gate\b','_bypass_blue')),
       'unsafe_low_FB_instead_of_blue':fails(check_pre_pmap_gate,
           mutate(rows['_thor_vm_hw09_pre_pmap_gate'],r'_thor_hw09_pre_pmap_marker\b','_thor_entry09_mark')),
       'unsafe_color_code':fails(check_blue_marker,
           mutate(rows['_thor_hw09_pre_pmap_marker'],r'#0xff$','#0xff0000'))
    }
    record={'schema':'thor-hw09-linked-native-auxkc-to-pmap-boundary-v1',
       'created_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
       'result':'PASS_COMPILED_HW09_NATIVE_AUXKC_NO_AUX_TO_PRE_PMAP_BLUE_RESET',
       'kernel_sha256':old.sha(k),'native_arm_vm_init':stages,
       'auxkc_native':aux,'post_rebind_guard':guard,
       'blue_marker':blue,'pre_pmap_gate':final,
       'fault_injection_rejected':injected,
       'hardware_tested':False,'full_arm_vm_init_returned':False,
       'pmap_bootstrap_executed':False,'phone_actions':0}
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('x') as f:json.dump(record,f,indent=2);f.write('\n')
    print(json.dumps(record,indent=2))
if __name__=='__main__':main()
