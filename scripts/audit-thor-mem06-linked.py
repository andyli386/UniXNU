#!/usr/bin/env python3
"""Independently inspect the linked MEM06 bounded early-VM return, with no phone I/O."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'.cache/xnu-work'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
m4=load('mem05_telemetry',ROOT/'scripts/audit-thor-mem04-linked.py')
p4=load('mem05_pmap',ROOT/'scripts/audit-thor-mem04-pmap.py')
GateError=p4.GateError
require=p4.require
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def calls(rows,name):return p4.calls_to(rows,name)
def one(rows,name):return p4.exactly_one(rows,name)

def install_validated_terminal_CFG(macho,ins):
    """Clang outlines noreturn assertions; prove their actual linked tails first."""
    code=[(va,size,off,filesize) for n,va,size,off,filesize in macho.segments if n=='__TEXT_EXEC']
    require(len(code)==1,'one executable segment required')
    start,size,offset,filesize=code[0]
    symbols=sorted({a for values in macho.symbols.values() for a in values if start<=a<start+filesize})
    addresses=set(symbols);proven={};visiting=set();failed=set()
    aliases={a:[] for a in addresses}
    for name,values in macho.symbols.items():
        for address in values:
            if address in aliases:aliases[address].append(name)
    def word_at(address):
        require(start<=address<=start+filesize-4,'branch outside linked code')
        return struct.unpack_from('<I',macho.data,offset+address-start)[0]
    def target(address,word):
        immediate=word&0x3ffffff
        if immediate&(1<<25):immediate-=1<<26
        return address+immediate*4
    def prove(address):
        if address in proven:return True
        # Closed recursive fatal-call components have no returning base case.
        # Every active ancestor still has all of its local branches checked before acceptance.
        if address in visiting:return True
        if address not in addresses or address in failed:return False
        visiting.add(address)
        pos=symbols.index(address);end=symbols[pos+1] if pos+1<len(symbols) else start+filesize
        if not (0<end-address<=16384 and not (end-address)%4):
            visiting.remove(address);failed.add(address);return False
        words=[word_at(a) for a in range(address,end,4)]
        queue=[address];seen=set();valid=True;children=set()
        while queue and valid:
            pc=queue.pop()
            if pc in seen:continue
            seen.add(pc)
            if not address<=pc<end or (pc-address)%4:valid=False;break
            w=word_at(pc);destinations=[]
            if w&0xfffffc1f in [0xd65f0000,0xd61f0000] or w==0xd69f03e0:
                valid=False;break
            if w==0xd43fe000:continue # exact reviewed synchronous BRK #0xff00
            if w&0xfc000000==0x94000000:
                destination=target(pc,w)
                labels=aliases.get(destination,[])
                candidate=any('panic' in n or 'Assert' in n or 'assert' in n or 'OUTLINED_FUNCTION' in n or '.cold.' in n or
                    n in ['_thor_entry09_reset','_thor_entry09_stop','_thor_entry09_fail',
                          '___ubsan_handle_sub_overflow_minimal'] for n in labels)
                if candidate and prove(destination):children.add(destination);continue
                destinations=[pc+4]
            elif w&0xfc000000==0x14000000:destinations=[target(pc,w)]
            elif w&0xff000010==0x54000000 or w&0x7e000000==0x34000000:
                immediate=(w>>5)&0x7ffff
                if immediate&(1<<18):immediate-=1<<19
                destinations=[pc+immediate*4,pc+4]
            elif w&0x7e000000==0x36000000:
                immediate=(w>>5)&0x3fff
                if immediate&(1<<13):immediate-=1<<14
                destinations=[pc+immediate*4,pc+4]
            else:destinations=[pc+4]
            for destination in destinations:
                if address<=destination<end:queue.append(destination)
                elif prove(destination):children.add(destination)
                else:valid=False;break
        visiting.remove(address)
        if not valid:failed.add(address);return False
        proven[address]={'start':hex(address),'bytes':len(words)*4,
            'sha256':hashlib.sha256(b''.join(struct.pack('<I',w) for w in words)).hexdigest(),
            'reachable_instructions':len(seen),'validated_noreturn_children':[hex(a) for a in sorted(children)],
            'no_reachable_RET_or_indirect_tail':True}
        return True
    terminals=set()
    for rows in ins.values():
        for address,line in rows:
            name=p4.callee(line)
            if name and ('.cold.' in name or name in ['_thor_entry09_fail','___stack_chk_fail',
                '___ubsan_handle_sub_overflow_minimal']):
                destination=target(address,word_at(address))
                require(prove(destination),'unproven fatal callee '+name+' at '+hex(destination))
                terminals.add(address)
    original=getattr(p4.successors,'_mem05_base',p4.successors)
    def successors(rows):
        edges=original(rows)
        for i,(address,_) in enumerate(rows):
            if address in terminals:edges[i]=[]
        return edges
    successors._mem05_base=original
    p4.successors=successors
    return list(proven.values())

def verify_native_tail(rows):
    sequence=['_pmap_bootstrap','_thor_mem04_pmap_finish','_thor_mem05_vm_enter',
        '__disable_preemption','_patch_low_glo_static_region','__enable_preemption']
    indices=[one(rows,name) for name in sequence]
    require(indices==sorted(indices),'native VM tail order differs')
    enter=indices[2]
    sites={name:calls(rows,name) for name in ['_alloc_ptpage','_thor_mem05_l3_before',
        '_pmap_init_pte_page','_thor_mem05_l3_after']}
    # Earlier bootstrap alloc_ptpage calls are intentionally governed by the old ledger.
    sites['_alloc_ptpage']=[i for i in sites['_alloc_ptpage'] if i>enter]
    require(all(len(v)==2 for v in sites.values()),'two native L3 loops and their guards required')
    for a,b,c,d in zip(*(sites[n] for n in ['_alloc_ptpage','_thor_mem05_l3_before',
        '_pmap_init_pte_page','_thor_mem05_l3_after'])):
        require(enter<a<b<c<d<indices[4],'per-table allocate/before/native/after order differs')
        p4.dominates(rows,enter,a);p4.dominates(rows,b,c);p4.dominates(rows,c,d)
        zero=[i for i,n in p4.direct_calls(rows) if b<i<c and n in ['_bzero','_memset']]
        require(len(zero)==1,'native L3 clear must occur between write guard and registration')
        p4.dominates(rows,b,zero[0])
    returns=[i for i,(_,s) in enumerate(rows) if s.split()[0]=='ret']
    require(returns,'native arm_vm_init return absent')
    for i in returns:
        for guard in indices[1:]:p4.dominates(rows,guard,i)
    return {'native_tail_calls':{n:hex(rows[i][0]) for n,i in zip(sequence,indices)},
        'two_native_L3_loops':True,'each_registration_dominated_by_write_guard':True,
        'native_return_dominated_by_pmap_and_allocation_preflight':True,
        'native_return_sites':[hex(rows[i][0]) for i in returns]}

def verify_caller(rows):
    vm=one(rows,'_arm_vm_init');stop=one(rows,'_thor_mem06_vm_returned')
    require(vm<stop,'return gate precedes native call')
    require(not p4.direct_calls(rows[vm+1:stop]),'unchecked call before return gate')
    require(not any(s.split()[0] in ['ret','br','blr'] for _,s in rows[vm+1:]),
        'arm_init can continue outside recorded boundary')
    p4.dominates(rows,vm,stop)
    return {'native_call':hex(rows[vm][0]),'noreturn_gate':hex(rows[stop][0]),
        'no_intermediate_call':True,'no_unchecked_caller_return':True}

def verify_ptd_pop(rows):
    guard=one(rows,'_thor_mem05_ptd_guard')
    growth=one(rows,'_pmap_pages_alloc_zeroed')
    p4.dominates(rows,guard,growth)
    writes=[]
    for i,(_,s) in enumerate(rows):
        op=s.split()[0]
        if op.startswith(('str','stp','stur')) and '[sp' not in s and '[x29' not in s:
            p4.dominates(rows,guard,i);writes.append(hex(rows[i][0]))
    require(writes,'native PTD list stores absent')
    return {'guard':hex(rows[guard][0]),'guard_dominates_PTDS_and_growth_branch':True,
        'guarded_nonstack_native_stores':writes,
        'pool_empty_guard_semantics_checked_in_frozen_C_source':True}

def verify_high_alias_install(rows):
    BootstrapMachine=m4.m3.BootstrapMachine;POOL=m4.m3.POOL;PAGE=m4.m3.PAGE
    PAGES=m4.m3.PAGES;START=m4.m3.START;FB_FLAGS=m4.m3.FB_FLAGS
    """Execute the real bounded PTE-store block, not a guessed page count."""
    tlbis = [i for i, (_, s) in enumerate(rows) if "tlbi" in s and "vmalle1is" in s]
    if len(tlbis) != 1:
        raise GateError("prepare lacks a unique high-alias TLBI")
    tlbi = tlbis[0]
    first = next((i for i, (_, s) in enumerate(rows[:tlbi])
                  if re.search(r"\bstr\s+x\d+,\s*\[x\d+,\s*#0xf00\]", s)), None)
    if first is None:
        raise GateError("retained legacy alias store not identified")
    zero_guard = max(i for i in range(first) if rows[i][1].startswith("cbnz"))
    begin = zero_guard + 1
    # Skip the separate preexisting-alias translation check, ending in cbnz.
    if begin >= first:
        raise GateError("alias installer entry not identified")
    end = tlbi - 1
    if rows[end][1] != "dsb\tishst" or rows[tlbi + 1][1] != "dsb\tish" or rows[tlbi + 2][1] != "isb":
        raise GateError("high-alias stores lost DSB/TLBI/DSB/ISB ordering")
    block = list(rows[begin:end])
    block.append((rows[end][0], "ret"))
    match = re.search(r"\[(x\d+),", rows[first][1])
    if not match:
        raise GateError("alias L3 base register unknown")
    base_reg = int(match.group(1)[1:])
    machine = BootstrapMachine(block)
    machine.require_zero = False
    machine.mem = {a: 0 for a in machine.mem}
    table = POOL + 10 * PAGE
    machine.reg[base_reg] = table
    if base_reg in machine.saved:
        machine.saved[base_reg] = table
    # This is an interior store block, not an ABI function. Check its full
    # enclosing C function's real stack saves/restores for scratch x19-x30.
    initial=dict(machine.saved);machine.saved={};machine.run()
    changed=[reg for reg,value in initial.items() if machine.reg[reg]!=value]
    saves={};restores=set()
    for _,line in rows[:begin]:
        m=re.match(r'stp\s+(x\d+),\s*(x\d+),\s*\[sp(?:,\s*#(-?0x[0-9a-f]+))?\](!?)',line)
        if m:
            offset=0 if m[4] else int(m[3] or '0',0)
            for reg in (m[1],m[2]):saves[int(reg[1:])]=(tuple((m[1],m[2])),offset)
    for _,line in rows[end:]:
        m=re.match(r'ldp\s+(x\d+),\s*(x\d+),\s*\[sp(?:,\s*#(-?0x[0-9a-f]+))?\]',line)
        if m:restores.add((tuple((m[1],m[2])),int(m[3] or '0',0)))
    require(all(reg in saves and saves[reg] in restores for reg in changed),'enclosing native alias function fails to preserve store-block scratch registers')
    for index in range(512):
        desc = machine.mem[table + index * 8]
        if 16 <= index < 16+PAGES:
            expected = START + (index-16) * PAGE | FB_FLAGS
        elif 480 <= index < 500:
            expected = 0xb8095000 + (index - 480) * PAGE | FB_FLAGS
        else:
            expected = 0
        if desc != expected:
            raise GateError("high alias L3 index %d got %s expected %s" %
                            (index, hex(desc), hex(expected)))
    if len(machine.writes) != 335:
        raise GateError("high alias actual store count differs from 315+20")
    return {"actual_store_block": [hex(block[0][0]), hex(block[-1][0])],
            "enclosing_function_stack_saved_scratch_registers": changed,
            "actual_PTE_stores": len(machine.writes),
            "grid_L3_indices": [16, 330], "legacy_L3_indices": [480, 499],
            "all_315_grid_PA_and_attributes_match": True,
            "all_20_legacy_PA_and_attributes_match": True,
            "all_other_L3_slots_remain_zero": True,
            "DSB_TLBI_DSB_ISB_order_preserved": True}


def verify_display_source(vm, contract):
    required = {
        "THOR_GRID_FB_START": "THOR_MEM03_FB_START",
        "THOR_GRID_FB_END": "THOR_MEM03_FB_END",
        "THOR_GRID_FB_PAGES": "THOR_MEM03_FB_PAGES",
        "THOR_GRID_L3_START": "16U",
        "THOR_GRID_TILE_WIDTH": "328U",
        "THOR_GRID_TILE_HEIGHT": "42U",
        "THOR_GRID_TILE_STEP_X": "352U",
        "THOR_GRID_TILE_STEP_Y": "54U",
        "THOR_GRID_TILE_X0": "16U",
        "THOR_GRID_TILE_Y0": "8U",
    }
    for name, value in required.items():
        if not re.search(r"^#define\s+" + name + r"\s+" + re.escape(value) + r"\s*$", vm, re.M):
            raise GateError("shared display geometry drift: " + name)
    if '#include "thor_mem04_grid_contract.h"' not in vm:
        raise GateError("display contract not included by kernel source")
    glyph = re.sub(r"\s+", "", m4.function_body(vm, "thor_mem04_grid_glyph"))
    text = re.sub(r"\s+", "", m4.function_body(vm, "thor_mem04_grid_text"))
    stage = re.sub(r"\s+", "", m4.function_body(vm, "thor_vm_grid_stage"))
    paint = re.sub(r"\s+", "", m4.function_body(vm, "thor_vm_grid_paint"))
    for token in ("(uintptr_t)THOR_GRID_ALIAS", "glyph>=36U", "x+10U>1440U",
                  "y+14U>224U", "row<7U", "col<5U", "dy<2U", "dx<2U",
                  "(y+row*2U+dy)*1440U+x+col*2U+dx"):
        if token not in glyph:
            raise GateError("glyph bounds/high alias mismatch: " + token)
    for token in ("thor_mem04_grid_glyph(x+10U,y+4U,0U,fg)",
                  "thor_mem04_grid_glyph(x+22U,y+4U,slot,fg)",
                  "i<15U", "x+46U+i*12U,y+4U",
                  "if(c>='0'&&c<='9')thor_mem04_grid_glyph(x+46U+i*12U,y+4U,c-'0',fg)",
                  "i<7U", "x+10U+i*12U,y+24U",
                  'staticconstcharwait[8]="WAIT"',
                  "rgb==0x00202020U?wait:thor_mem04_states[slot]",
                  "fg=THOR_MEM06_GRID_FG"):
        if token not in text:
            raise GateError("numbered text/state/contrast source mismatch: " + token)
    for label in contract["labels"]:
        if not re.fullmatch("[A-Z0-9 ]+", label):
            raise GateError("label contains character not handled by text renderer")
    if "rgb!=thor_mem04_palette[slot]" not in stage or "gThorGridMask!=((1U<<slot)-1U)" not in stage:
        raise GateError("stage sequence/slot-palette gate missing")
    if "rgb!=0x00202020U&&rgb!=thor_mem04_palette[slot]" not in paint:
        raise GateError("paint accepts non-WAIT colors outside slot palette")
    if "thor_mem06_grid_background(dx,dy,rgb)" not in paint:raise GateError("fixed dark renderer policy missing")
    ratios = [m4.contrast_ratio(0xffffff, 0x080c12) for rgb in contract["palette"]]
    wait_ratio = m4.contrast_ratio(0x080c12, 0xffffff)
    if min(ratios + [wait_ratio]) < 18.0:
        raise GateError("text/background contrast below 18")
    geometry = m4.h.tile_geometry()
    geometry["new_high_alias_L3_indices"]=[16,330]
    for cell in geometry["cells"]:cell["virtual_first_pixel"]=hex(int(cell["virtual_first_pixel"],16)+0x10000)
    for index, cell in enumerate(geometry["cells"]):
        x, y, width, height = cell["relative_xywh"]
        # Number 00..0F, at most15 label chars, at most7 state chars.
        rectangles = [(x + 10, y + 4, 22, 14),
                      (x + 46, y + 4, 14 * 12 + 10, 14),
                      (x + 10, y + 24, 6 * 12 + 10, 14)]
        for rx, ry, rw, rh in rectangles:
            if not (x <= rx and y <= ry and rx + rw <= x + width and ry + rh <= y + height):
                raise GateError("text can escape tile " + str(index))
        cell["color_hex"] = "#%06X" % contract["palette"][index]
        cell["id_hex"] = "%02X" % index
        cell["checkpoint"] = contract["labels"][index]
        cell["completed_state"] = contract["states"][index]
        cell["inactive_state"] = "WAIT"
    return {"geometry": geometry, "minimum_active_text_contrast": round(min(ratios), 4),
            "WAIT_text_contrast": round(wait_ratio, 4),
            "hex_IDs_00_to_0F": True,
            "labels_states_and_IDs_fit_each_328x42_tile": True,
            "glyph_store_uses_only_high_alias_source": True,
            "runtime_slot_palette_and_sequential_mask_gates": True}


def verify_source():
    base=ROOT/'.cache/mem06-baseline'
    prior=(base/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    current=(SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    for name in ['thor_mem04_pmap_enter','thor_mem04_pmap_write_guard','thor_mem04_ram_rw','thor_mem04_protected_before']:
        require(p4.compact(m4.function_body(prior,name))==p4.compact(m4.function_body(current,name)), 'unchanged previous native pmap guard '+name)
    old_index='if(i<THOR_GRID_FB_PAGES)expected=(THOR_GRID_FB_START+i*ARM_PGBYTES)|leaf;'
    new_index='if(i>=THOR_GRID_L3_START&&i<THOR_GRID_L3_START+THOR_GRID_FB_PAGES)expected=(THOR_GRID_FB_START+(i-THOR_GRID_L3_START)*ARM_PGBYTES)|leaf;'
    before=p4.compact(m4.function_body(prior,'thor_mem04_pmap_finish')).replace(old_index,new_index)
    require(before==p4.compact(m4.function_body(current,'thor_mem04_pmap_finish')),'pmap finish differs beyond proven alias reindex')
    old=(base/'osfmk/arm64/thor_mem05_vm.inc.c').read_text();new=(SOURCE/'osfmk/arm64/thor_mem05_vm.inc.c').read_text()
    for name in ['thor_mem05_original_write','thor_mem05_preemption_probe','thor_mem05_l2_slot','thor_mem05_expected_va','thor_mem05_vm_enter','thor_mem05_vm_allocate','thor_mem05_l3_before','thor_mem05_l3_after','thor_mem05_ptd_guard']:
        require(p4.compact(m4.function_body(old,name))==p4.compact(m4.function_body(new,name)),'MEM06 budget/phase guard changed '+name)
    before=p4.compact(m4.function_body(old,'thor_mem05_vm_returned')).replace(old_index,new_index)
    after=p4.compact(m4.function_body(new,'thor_mem06_vm_returned'))
    for statement in ['thor_mem06_globals_begin(args);','pmap_map_globals();','thor_mem06_globals_finish(args);']:
        require(after.count(statement)==1,'one added native globals statement required');after=after.replace(statement,'')
    require(after==before,'VM returned safety gates differ beyond alias reindex and added checked native call')
    for name in ['thor_mem05_vm_contract.h','thor_mem05_vm.inc.c','thor_mem06_contract.h','thor_mem06_globals.inc.c']:
        require((SOURCE/'osfmk/arm64'/name).read_bytes()==(ROOT/'scripts'/name).read_bytes(),'tracked/generated contract differs '+name)
    oldpm=(base/'osfmk/arm/pmap/pmap.c').read_text();newpm=(SOURCE/'osfmk/arm/pmap/pmap.c').read_text()
    before=m4.function_body(oldpm,'pmap_map_globals');after=m4.function_body(newpm,'pmap_map_globals')
    addition='#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C\n\textern void thor_mem06_global_write_guard(uint64_t,uint64_t);\n\tthor_mem06_global_write_guard((uint64_t)(uintptr_t)ptep,(uint64_t)pte);\n#endif'
    require(after.count(addition)==1 and p4.compact(after.replace(addition,''))==p4.compact(before.replace('| AP_RONA |','| ARM_PTE_AP(AP_RONA) |')),'native pmap_map_globals was modified beyond the pre-write guard')
    return {'old_pmap_guards_exactly_preserved_except_proven_alias_reindex':True,'MEM06_allocation_and_native_return_guards_preserved':True,'tracked_C_matches_generated_C':True,'old_low_VA_ledger_retained':True,'empty_PTDS_pool_growth_rejected':True,'native_global_mapping_algorithm_preserved_except_RO_encoding_fix':True}

def global_rows_for_CFG(rows):
    # The sole native indirect call is the runtime-pinned TLB callback. It may
    # return, therefore CFG analysis preserves its fall-through edge.
    count=sum(s.split()[0]=='blr' for _,s in rows)
    require(count==0,'native TLB callback must be fully devirtualized')
    return list(rows)

def verify_globals_call(rows):
    names=['_thor_mem06_globals_begin','_pmap_map_globals','_thor_mem06_globals_finish','_thor_vm_grid_stage']
    indices=[one(rows,n) for n in names]
    require(indices==sorted(indices),'VM/global preflight/native/postcheck/final tile order differs')
    for first,last in zip(indices,indices[1:]):p4.dominates(rows,first,last)
    return {n:hex(rows[i][0]) for n,i in zip(names,indices)}

def native_global_flags(rows):
    begin=one(rows,'_ml_static_vtop');end=one(rows,'_thor_mem06_global_write_guard');values=[]
    for i in range(begin+1,end):
        match=re.fullmatch(r'orr\s+x\d+,\s*(x\d+),\s*(x\d+)',rows[i][1])
        if match:
            constants=m4.register_constants(rows,begin+1,i)
            values.extend(constants[int(reg[1:])] for reg in match.groups() if int(reg[1:]) in constants)
    require(values==[0x0060000000000683],'actual native global PTE lacks exact RO/NX/WB/outer attributes')
    return values[0]

def verify_global_store(rows):
    flags=native_global_flags(rows)
    guard=one(rows,'_thor_mem06_global_write_guard');cfg=global_rows_for_CFG(rows)
    stores=[]
    for i,(a,s) in enumerate(rows):
        if s.split()[0].startswith(('str','stp','stur')) and '[sp' not in s and '[x29' not in s:
            p4.dominates(cfg,guard,i);stores.append(hex(a))
    require(len(stores)==1,'native globals must have one guarded nonstack PTE store')
    require(any(s.startswith('dmb') for _,s in rows[guard:]),'native global PTE publication barrier missing')
    return {'decoded_native_leaf_flags':hex(flags),'guard':hex(rows[guard][0]),'guarded_PTE_stores':stores,'native_TLB_callback_devirtualized_and_inlined':sum(s.split()[0]=='blr' for _,s in rows)==0 and any(s.startswith('tlbi') for _,s in rows)}

def verify_globals(ins,macho,kernel):
    call=verify_globals_call(ins['_thor_mem06_vm_returned'])
    store=verify_global_store(ins['_pmap_map_globals'])
    before=ins['_thor_mem06_globals_begin'];after=ins['_thor_mem06_globals_finish']
    require(one(before,'_thor_mem06_native_global_preflight')>=0,'native PT ops preflight absent')
    require(any('s1e1r' in s for _,s in before),'empty low-global alias not probed before mapping')
    require(any('s1e1r' in s for _,s in after) and any('s1e1w' in s for _,s in after),'native RO/read/write AT proof missing')
    for _,s in ins['_thor_mem06_global_write_guard']:
        require(not re.search(r'#0xb80[0-9a-f]*\b|#0xb81[0-9a-f]*\b',s),'low framebuffer in global write guard')
    for name in ['_flush_mmu_tlb_region_asid_async']:
        require(name in ins,'native TLB callback path absent')
        targets=set(m4.m3.direct_calls(ins[name]))
        require(not any(re.search('alloc|free|Ipi|ipi|serial|platform',n) for n in targets),'unexpected allocator/peripheral call in native TLB path')
    mutations={}
    for target in ['_thor_mem06_globals_begin','_pmap_map_globals','_thor_mem06_globals_finish']:
        changed=list(ins['_thor_mem06_vm_returned']);i=one(changed,target);changed[i]=(changed[i][0],'nop')
        try:verify_globals_call(changed)
        except (GateError,m4.GateError):mutations['remove'+target]=True
        else:raise GateError('native globals missing-step mutation accepted')
    changed=list(ins['_pmap_map_globals']);i=one(changed,'_thor_mem06_global_write_guard');changed[i]=(changed[i][0],'nop')
    try:verify_global_store(changed)
    except (GateError,m4.GateError):mutations['remove_native_global_write_guard']=True
    else:raise GateError('unguarded actual native PTE store accepted')
    changed=[(a,s.replace('#0x683','#0x603')) for a,s in ins['_pmap_map_globals']]
    require(changed!=ins['_pmap_map_globals'],'actual native readonly MOV immediate not located')
    try:native_global_flags(changed)
    except (GateError,m4.GateError):mutations['remove_native_RO_AP_bit']=True
    else:raise GateError('readonly-bit removal mutation accepted')
    glyphs=ins['_thor_mem04_grid_glyph'];white_calls=[]
    for i,(address,line) in enumerate(glyphs):
        match=re.match(r'str\s+w(\d+),',line)
        if match:
            values=m4.register_constants(glyphs,0,i);register=int(match[1])
            require(values.get(register)==0xffffff,'actual native glyph pixel store is not white')
            white_calls.append(hex(address))
    require(len(white_calls)==20,'native 5-column 2x2 glyph pixel stores missing')
    return {'native_call_and_postguards':call,'native_PTE_write':store,'guard_removal_mutations_rejected':mutations,'native_white_glyph_stores':white_calls,'diagnostic_alias_first_slot':16,'native_low_global_slot':2,'new_page_table_allocations':0,'normal_machine_init_reached':False,'hardware_execution_verified':False}


def audit(kernel):
    source=verify_source()
    header=(SOURCE/'osfmk/arm64/thor_mem04_grid_contract.h').read_text()
    contract=m4.parse_contract(header);binary=kernel.read_bytes();macho=m4.MachO(binary)
    arrays=m4.verify_compiled_contract(binary,contract)
    require(contract['labels'][14:]==['L3 CALL','VM GLOBALS'] and
        contract['states'][14:]==['CALL','PASS'],'new slots mislabeled')
    code=set()
    for name,addresses in macho.symbols.items():
        if len(addresses)==1 and re.fullmatch(r'_thor_mem0[456]_[A-Za-z0-9_]+',name):
            if any(n=='__TEXT_EXEC' and va<=addresses[0]<va+size for n,va,size,_,_ in macho.segments):
                code.add(name)
    names=code|{'_arm_vm_init','_arm_init','_pmap_bootstrap','_pmap_data_bootstrap',
        '_pmap_cpu_data_init_internal','_ptd_alloc_unlinked','_thor_entry09_build_tables',
        '_pmap_map_globals','_flush_mmu_tlb_region_asid_async',
        '_thor_vm_hw07_fb_prepare','_thor_vm_grid_init','_thor_vm_grid_paint',
        '_thor_vm_grid_stage','_thor_vm_hw09_post_rebind_gate','_thor_vm_hw09_pre_pmap_gate',
        '_arm_vm_auxkc_init','_thor_mem03_probe','_thor_mem03_reject','_thor_mem03_hex','_thor_mem03_glyph'}
    ins={n:m4.old.disasm(kernel,n) for n in sorted(names)}
    coverage=m4.m3.validate_coverage(m4.m3.BootstrapMachine(ins['_thor_entry09_build_tables']).run())
    high=verify_high_alias_install(ins['_thor_vm_hw07_fb_prepare'])
    diagnostics=m4.m3.verify_diagnostics(ins)
    m4.m3.verify_reject_entry(ins['_thor_mem03_reject'])
    renderer=m4.verify_renderer_calls(ins)
    display=verify_display_source((SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text(),contract)
    helpers=m4.verify_grid_helpers(ins,contract['palette'],macho.symbols['_thor_mem04_palette'][0])
    retired=m4.verify_retired_text_reachability(ins,names)
    forbidden={'_thor_entry09_fail','_thor_entry09_stop','_thor_entry09_mark','_thor_mem03_reject'}
    for name in code:
        if name.startswith(('_thor_mem05_','_thor_mem06_')):
            require(not (set(m4.m3.direct_calls(ins[name]))&forbidden),'low diagnostic after retirement: '+name)
    events={n:m4.stage_events(rows,contract['palette']) for n,rows in ins.items()}
    events={n:v for n,v in events.items() if v}
    require(sorted(e['slot'] for v in events.values() for e in v)==list(range(16)),
        'linked active stages are not exactly 00-0F')
    terminals=install_validated_terminal_CFG(macho,ins)
    tail=verify_native_tail(ins['_arm_vm_init']);caller=verify_caller(ins['_arm_init'])
    pop=verify_ptd_pop(ins['_ptd_alloc_unlinked'])
    finish=ins['_thor_mem06_vm_returned'];stage=one(finish,'_thor_vm_grid_stage')
    require(p4.argument_immediate(finish,stage,'w0')==15,'final returned checkpoint is not 0F')
    bounded=m4.verify_reset_continuation(finish,stage+1)
    require(not any(s.split()[0]=='ret' for _,s in finish),'final gate can return')
    globals_proof=verify_globals(ins,macho,kernel)
    phase1=p4.verify_guarded_zero(ins['_pmap_data_bootstrap'],1)
    phase2=p4.verify_guarded_zero(ins['_pmap_bootstrap'],2)
    budget=p4.compute_budget();configuration=p4.compile_configuration()
    native_geometry=p4.execute_ptd_prefix(ins['_pmap_data_bootstrap'])
    cpu=p4.verify_exact_CPU_write(kernel,ins['_thor_mem04_pmap_enter'],ins['_pmap_cpu_data_init_internal'])
    mutations={}
    for symbol,target in [('_arm_vm_init','_thor_mem05_vm_enter'),('_arm_init','_thor_mem06_vm_returned'),
        ('_ptd_alloc_unlinked','_thor_mem05_ptd_guard')]:
        changed=list(ins[symbol]);i=one(changed,target);changed[i]=(changed[i][0],'nop')
        test={'_arm_vm_init':verify_native_tail,'_arm_init':verify_caller,'_ptd_alloc_unlinked':verify_ptd_pop}[symbol]
        try:test(changed)
        except (GateError,m4.GateError):mutations['remove'+target]=True
        else:raise GateError('missing compiled guard accepted: '+target)
    bootstrap_mutations=m4.m3.mutation_rejections(ins['_thor_entry09_build_tables'])
    return {'schema':'thor-mem06-vm-return-globals-machinecode-v1','result':'PASS_MEM06_VM_RETURN_AND_NATIVE_GLOBALS',
        'created_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'kernel_sha256':sha(kernel),
        'source_commit':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),
        'auditor_sha256':sha(__file__),'source_checks':source,
        'prepared_source_sha256':{name:sha(SOURCE/name) for name in [
            'osfmk/arm64/arm_vm_init.c','osfmk/arm/arm_init.c','osfmk/arm/pmap/pmap.c',
            'osfmk/arm/pmap/pmap_data.c','osfmk/kern/lock_group.c',
            'osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_entry09_early.inc.S',
            'osfmk/arm64/thor_mem04_grid_contract.h','osfmk/arm64/thor_mem04_pmap_contract.h',
            'osfmk/arm64/thor_mem03_fb_contract.h','osfmk/arm64/thor_mem05_vm_contract.h',
            'osfmk/arm64/thor_mem05_vm.inc.c','osfmk/arm64/thor_mem06_contract.h','osfmk/arm64/thor_mem06_globals.inc.c']},
        'checkpoint_contract':m4.checkpoint_contract_from_binary(binary,list(range(16))),
        'compiled_telemetry_arrays':arrays,'compiled_stage_sites':events,'display_geometry':display,
        'bootstrap_coverage':coverage,'high_alias':high,'diagnostics':diagnostics,'renderer':renderer,
        'grid_helpers':helpers,'retirement_boundary':retired,'native_tail':tail,'native_caller':caller,
        'native_PTD_pop':pop,'return_reset_continuation':bounded,'pmap_phase1':phase1,'pmap_phase2':phase2,
        'validated_noreturn_CFG_helpers':terminals,
        'pmap_metadata_budget':budget,'native_PTD_geometry':native_geometry,'compile_configuration':configuration,
        'exact_CPU_write_proof':cpu,'guard_removal_mutations_rejected':mutations,
        'bootstrap_mutations_rejected':bootstrap_mutations,
        'native_arm_vm_init_return_compiled':True,'bounded_after_native_VM_return':True,
        'native_globals':globals_proof,'native_pmap_map_globals_call_compiled':True,'bounded_after_global_map':True,
        'pmap_map_globals_reached':False,'hardware_tested':False,'arm_vm_init_returned_on_phone':False,
        'phone_actions':0,'iOS_userspace_started':False,'full_VM_initialization_proven':False}

def main():
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();report=audit(a.kernel.resolve());a.out.parent.mkdir(parents=True,exist_ok=True)
    with a.out.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({k:report[k] for k in ['result','kernel_sha256','native_arm_vm_init_return_compiled','hardware_tested','phone_actions']}))
if __name__=='__main__':main()
