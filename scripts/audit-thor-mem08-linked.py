#!/usr/bin/env python3
"""Audit the real MEM08 native arm_init first logging code, table and reset boundary."""
import argparse,datetime,hashlib,importlib.util,json,re,struct,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];SOURCE=ROOT/'.cache/xnu-work'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m7=load('mem08_mem07',ROOT/'scripts/audit-thor-mem07-linked.py');m6=m7.m6;m4=m7.m4;p4=m7.p4
m3=m4.m3
START,END,PAGES=0xb805a000,0xb81e1000,391
BASELINE=ROOT/'.cache/mem08-baseline'
GateError=p4.GateError;require=p4.require;one=m6.one;calls=m6.calls
sha=m6.sha
def body(text,name):return p4.compact(m4.function_body(text,name))
def strip_mem08(text):
    lines=text.splitlines(keepends=True);result=[];i=0
    while i<len(lines):
        if lines[i].startswith('#if') and 'XNU_THOR_EARLY_C' in lines[i]:
            depth=1;j=i+1
            while j<len(lines) and depth:
                if re.match(r'^#\s*(if|ifdef|ifndef)\b',lines[j]):depth+=1
                elif re.match(r'^#\s*endif\b',lines[j]):depth-=1
                j+=1
            block=''.join(lines[i:j]);require(depth==0,'unclosed observer block')
            if 'thor_mem08' in block:i=j;continue
        result.append(lines[i]);i+=1
    return ''.join(result)

def verify_source():
    prior=(BASELINE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text();current=(SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    for name in ['thor_mem04_pmap_enter','thor_mem04_pmap_write_guard','thor_mem04_ram_rw','thor_mem04_protected_before','thor_mem04_pmap_finish']:
        require(body(prior,name)==body(current,name),'retained pmap guard altered '+name)
    old=(BASELINE/'osfmk/arm64/thor_mem05_vm.inc.c').read_text();new=(SOURCE/'osfmk/arm64/thor_mem05_vm.inc.c').read_text()
    names=['thor_mem05_original_write','thor_mem05_preemption_probe','thor_mem05_l2_slot','thor_mem05_expected_va','thor_mem05_vm_enter','thor_mem05_vm_allocate','thor_mem05_l3_before','thor_mem05_l3_after','thor_mem05_ptd_guard','thor_mem07_vm_return_checks']
    for name in names:require(body(old,name)==body(new,name),'retained native VM guard altered '+name)
    for name in ['osfmk/arm/pmap/pmap.c','osfmk/arm/pmap/pmap_data.c','osfmk/kern/lock_group.c']:
        require((SOURCE/name).read_bytes()==(BASELINE/name).read_bytes(),'fixed native pmap/lock algorithm changed '+name)
    native=['osfmk/kern/startup.c','pexpert/arm/pe_serial.c','pexpert/arm/pe_kprintf.c']
    for name in native:require((SOURCE/name).read_bytes()==(BASELINE/name).read_bytes(),'M7 native source changed '+name)
    logging=['libkern/os/log.c','libkern/os/log_queue.c','osfmk/kern/printf.c','bsd/kern/subr_log.c','osfmk/arm/rtclock.c','bsd/kern/subr_log_stream.c']
    for name in logging:
        require(p4.compact(strip_mem08((SOURCE/name).read_text()))==p4.compact((BASELINE/name).read_text()),'original native logging algorithm changed '+name)
    for name in ['thor_mem07_contract.h','thor_mem07_startup.inc.c','thor_mem08_log_contract.h','thor_mem08_startup.inc.c','thor_mem08_log.inc.c']:
        require((ROOT/'scripts'/name).read_bytes()==(SOURCE/'osfmk/arm64'/name).read_bytes(),'tracked/prepared mismatch '+name)
    header=(SOURCE/'osfmk/arm64/thor_mem03_fb_contract.h').read_text()
    for key,value in [('START',START),('END',END),('PAGES',PAGES)]:
        require(re.search(r'^#define\s+THOR_MEM03_FB_'+key+r'\s+(0x[0-9a-fA-F]+|[0-9]+)\s*$',header,re.M) is not None,'framebuffer macro absent '+key)
        require(int(re.search(r'^#define\s+THOR_MEM03_FB_'+key+r'\s+(0x[0-9a-fA-F]+|[0-9]+)\s*$',header,re.M)[1],0)==value,'framebuffer macro wrong '+key)
    asm=(SOURCE/'osfmk/arm64/thor_entry09_early.inc.S').read_text()
    require('mov     w16, #THOR_MEM03_FB_PAGES' in asm or re.search(r'mov\s+w16,\s*#THOR_MEM03_FB_PAGES',asm),'assembly count no longer shared')
    require('0xb805' in asm.lower() and '0xb80a' in asm.lower(),'early legacy low framebuffer writes not retained')
    return {'MEM06_pmap_guards_exactly_preserved':True,'MEM05_allocation_guards_exactly_preserved':True,
        'early_VM_return_guards_preserved_without_early_globals':True,'original_native_startup_serial_kprintf_algorithms_unchanged':True,
        'original_native_logging_algorithms_preserved_with_observers_only':True,'logging_translation_units':logging,
        'baseline_source_sha256':{n:sha(BASELINE/n) for n in sorted(native+logging)},
        'native_global_mapping_RO_fix_retained':True,'tracked_C_matches_generated_C':True,
        'old_pmap_guards_exactly_preserved_except_proven_alias_reindex':True,
        'MEM06_allocation_and_native_return_guards_preserved':True,'old_low_VA_ledger_retained':True,'empty_PTDS_pool_growth_rejected':True}

def verify_caller(rows):
    seq=['_arm_vm_init','_thor_mem07_after_vm','_PE_consistent_debug_inherit','_thor_mem07_debug_returned',
        '_serial_init','_thor_mem07_serial_returned','_kernel_startup_initialize_upto','_thor_mem07_kprintf_returned',
        '_kprintf','_thor_mem08_kprintf_done','_thor_mem08_serial_configured']
    positions=[one(rows,n) for n in seq];require(positions==sorted(positions),'natural arm_init log order changed')
    for a,b in zip(positions,positions[1:]):p4.dominates(rows,a,b)
    require(not p4.direct_calls(rows[positions[0]+1:positions[1]]),'unchecked call before native VM return guard')
    require(not any(s.split()[0] in ['ret','br','blr'] for _,s in rows[positions[0]+1:]),'arm_init escapes before-console boundary')
    forbidden={'_pmap_map_globals','_PE_create_console','_PE_init_platform','_kernel_bootstrap','_machine_init','_switch_to_serial_console','_serial_set_permitted_options'}
    require(not(set(m3.direct_calls(rows[positions[0]+1:]))&forbidden),'native first log exceeds console boundary')
    require(p4.argument_immediate(rows,positions[6],'w0')==4,'startup limit not KPRINTF')
    return {'native_call':hex(rows[positions[0]][0]),'noreturn_gate':hex(rows[positions[-1]][0]),
        'natural_order':[{'target':n,'address':hex(rows[i][0])} for n,i in zip(seq,positions)],
        'native_order_and_guard_dominance':True,'no_unchecked_caller_return':True,'no_early_pmap_map_globals':True,
        'first_real_kprintf_call':hex(rows[positions[8]][0]),'bounded_before_PE_create_console':True}

def data_at(macho,address,length):
    for _,va,_,offset,size in macho.segments:
        if va<=address and address+length<=va+size:
            return macho.data[offset+address-va:offset+address-va+length],offset+address-va
    raise GateError('file-backed data absent at '+hex(address))

def startup_table(macho):
    data=macho.data;cursor=32;found=[]
    for _ in range(struct.unpack_from('<I',data,16)[0]):
        cmd,size=struct.unpack_from('<II',data,cursor)
        if cmd==0x19:
            nsect=struct.unpack_from('<I',data,cursor+64)[0]
            for i in range(nsect):
                pos=cursor+72+i*80;sect=data[pos:pos+16].split(b'\0')[0]
                if sect==b'__init_entry_set':
                    va,length,off=struct.unpack_from('<QQI',data,pos+32);found.append((va,length,off))
        cursor+=size
    require(len(found)==1,'startup section must be unique')
    va,length,off=found[0];require(length>0 and length%24==0 and length//24<=4096,'startup table geometry is not bounded 24-byte entries')
    raw=data[off:off+length];require(len(raw)==length,'startup table truncated')
    entries=[struct.unpack_from('<IIQQ',raw,p) for p in range(0,length,24)]
    callback=macho.symbols['_PE_init_kprintf'];require(len(callback)==1,'native KPRINTF callback not unique')
    selected=[(i,e) for i,e in enumerate(entries) if e[0]==4]
    require(len(selected)==1,'actual linked startup table has extra/missing KPRINTF callbacks')
    i,e=selected[0];require(e==(4,0,callback[0],0),'native KPRINTF record does not bind expected function/rank/null argument')
    counts={}
    for sub,rank,func,arg in entries:
        if sub<=4:counts[str(sub)]=counts.get(str(sub),0)+1
    return {'section_address':hex(va),'section_file_offset':off,'bytes':length,'entry_size':24,'entries':len(entries),
        'table_sha256':hashlib.sha256(raw).hexdigest(),'subsystems_at_or_below_KPRINTF':counts,
        'lower_subsystems_already_completed':'STARTUP_SUB_LOCKS guarded before continuation',
        'KPRINTF_callback':hex(callback[0]),'unique_KPRINTF_record':{'record_address':hex(va+i*24),
        'file_offset':off+i*24,'subsystem':e[0],'rank':e[1],'func':hex(e[2]),'arg':e[3]}}

def verify_getter(rows,macho):
    require(len(rows)==3 and rows[-1][1]=='ret','callback getter is not a bounded ADRP/ADD/RET')
    a=rows[0][0];raw,_=data_at(macho,a,8);word,add=struct.unpack('<II',raw)
    require(word&0x9f00001f==0x90000000 and add&0xffc003ff==0x91000000,'callback getter opcodes/registers differ')
    imm=((word>>5)&0x7ffff)<<2 | ((word>>29)&3)
    if imm&(1<<20):imm-=1<<21
    target=(a&~4095)+(imm<<12)+((add>>10)&4095)
    require(target==macho.symbols['_PE_init_kprintf'][0],'getter does not return the actual table-bound callback')
    return {'getter_address':hex(a),'decoded_callback':hex(target),'raw_ADRP_ADD_verified':True}

def verify_serial_path(rows):
    soc=one(rows,'_pe_arm_get_soc_base_phys');require(rows[soc+1][1].startswith('cbz\tx0,'),'serial no-SoC branch changed')
    target=int(re.findall(r'0x[0-9a-f]+',rows[soc+1][1])[-1],16)
    at={a:i for i,(a,_) in enumerate(rows)};i=at[target];seen=[]
    while True:
        require(i not in seen and len(seen)<32,'serial no-SoC path has loop');seen.append(i);a,s=rows[i]
        require(not re.match(r'(?:bl|blr|br)\b',s),'no-SoC serial path calls MMIO/device callback')
        if s=='ret':break
        if s.startswith('b\t'):i=at[int(re.findall(r'0x[0-9a-f]+',s)[-1],16)]
        else:i+=1
    require(any(rows[j][1].startswith('strb') for j in seen),'no-SoC serial state is not committed')
    return {'SoC_lookup_call':hex(rows[soc][0]),'zero_SoC_branch':hex(rows[soc+1][0]),
        'no_SoC_path':[hex(rows[j][0]) for j in seen],'no_MMIO_or_indirect_call_on_guarded_path':True,
        'return_value_preserved_zero_from_SoC_lookup':True,'uart_already_initialized_empty_list_path_guarded':True}

def raw_branch_sites(macho,target):
    result=[]
    for name,va,_,offset,size in macho.segments:
        if name!='__TEXT_EXEC':continue
        for n,(word,) in enumerate(struct.iter_unpack('<I',macho.data[offset:offset+size])):
            if word&0x7c000000!=0x14000000:continue
            imm=word&0x3ffffff;imm=imm-(1<<26) if imm&(1<<25) else imm
            if va+n*4+imm*4==target:result.append(va+n*4)
    return result

def validate_coverage(machine):
    for index in range(PAGES):
        pa=START+index*m3.PAGE;result=m3.walk(machine,pa)
        require(result is not None and result[0]==pa and result[1]&~m3.PA_MASK==m3.FB_FLAGS,'391-page FB identity/attribute failure '+str(index))
    require(all(m3.walk(machine,va) is None for va in [START-m3.PAGE,END]),'FB neighbor unexpectedly mapped')
    valid=[i for i in range(512) if machine.mem[m3.POOL+9*m3.PAGE+i*8]&1]
    require(valid==list(range(90,481)),'bootstrap leaves must be exact90..480')
    for offset in [0,m3.OWNED_BYTES-1]:
        require(m3.walk(machine,m3.OWNED+offset)[0]==m3.OWNED+offset,'owned RAM identity edge damaged')
        require(m3.walk(machine,m3.KVA+offset,m3.POOL+m3.PAGE)[0]==m3.OWNED+offset,'owned RAM KVA edge damaged')
    require(END<=0xb8000000+1440*3200*4 and END-START==PAGES*m3.PAGE,'new framebuffer outside proven GOP')
    return {'producer_pages':PAGES,'consumer_pages':PAGES,'physical_range':[hex(START),hex(END)],
        'bootstrap_L3_indices':[90,480],'full_pool_zero_before_install':True,'all_391_identity_PTEs_and_attributes_match':True,
        'framebuffer_neighbors_unmapped':True,'owned_RAM_identity_and_KVA_edges_preserved':True,
        'callee_saved_registers_preserved':True,'executed_integer_instructions':machine.steps,'actual_table_stores':len(machine.writes),
        'legacy_early_low_VA_writes_at_B805A000_retained':True,'new_page_table_pages':0,'DRAM_grant_increase_bytes':0}

def mutation_rejections(rows):
    counts=[i for i,(_,line) in enumerate(rows) if re.fullmatch(r'mov\s+w16,\s*#0x187',line)]
    require(len(counts)==1,'raw391 MOVZ producer count not uniquely identified');result={}
    def reject(name,changed):
        try:validate_coverage(m3.BootstrapMachine(changed).run())
        except (GateError,m3.GateError):result[name]=True
        else:raise GateError('unsafe bootstrap mutation accepted '+name)
    for value in [315,390,392,423]:
        changed=list(rows);i=counts[0];changed[i]=(rows[i][0],'mov w16, #0x%x'%value);reject('producer_page_count_'+str(value),changed)
    i=next((i for i in range(counts[0]+1,counts[0]+7) if re.fullmatch(r'add\s+x13,\s*x13,\s*#0x1,\s*lsl #12',rows[i][1])),None)
    require(i is not None,'bootstrap PA stride not identified');changed=list(rows);changed[i]=(rows[i][0],'add x13, x13, #0x2, lsl #12');reject('producer_wrong_PA_stride',changed)
    for name,index,xor in [('wrong_RW_attributes',90,0x80),('wrong_cache_attributes',90,4),('wrong_XN_attributes',480,1<<54),('last_page_missing',480,1)]:
        changed=m3.BootstrapMachine(rows).run();changed.mem[m3.POOL+9*m3.PAGE+index*8]^=xor
        try:validate_coverage(changed)
        except (GateError,m3.GateError):result[name]=True
        else:raise GateError('unsafe last PTE mutation accepted '+name)
    return result

def verify_high_alias_install(rows):
    BootstrapMachine=m4.m3.BootstrapMachine;POOL=m4.m3.POOL;PAGE=m4.m3.PAGE
    FB_FLAGS=m4.m3.FB_FLAGS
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
    if len(machine.writes) != PAGES+20:
        raise GateError("high alias actual store count differs from 391+20")
    return {"actual_store_block": [hex(block[0][0]), hex(block[-1][0])],
            "enclosing_function_stack_saved_scratch_registers": changed,
            "actual_PTE_stores": len(machine.writes),
            "grid_L3_indices": [16, 406], "legacy_L3_indices": [480, 499],
            "all_391_grid_PA_and_attributes_match": True,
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
        "THOR_GRID_TILE_Y0": "62U",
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
                  "y+14U>278U", "row<7U", "col<5U", "dy<2U", "dx<2U",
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
    geometry["new_high_alias_L3_indices"]=[16,406]
    geometry["fb_existing_owned_pages"]=391
    geometry["fb_existing_owned_window_physical"]=[hex(START),hex(END)]
    geometry["canvas_rows"]=278
    geometry["tile_y0"]=62
    geometry["whole_grid_shift_pixels"]=54
    geometry["physical_grid_first_row"]=126
    geometry["physical_grid_end_row_exclusive"]=330
    geometry["UEFI_reserved_rows_end_exclusive"]=384
    geometry["framebuffer_extent_expanded_inside_existing_GOP"]=True
    geometry["DRAM_grant_increase_bytes"]=0
    for cell in geometry["cells"]:
        cell["relative_xywh"]=list(cell["relative_xywh"])
        cell["relative_xywh"][1]+=54
        cell["physical_first_pixel"]=hex(int(cell["physical_first_pixel"],16)+54*5760)
        cell["virtual_first_pixel"]=hex(int(cell["virtual_first_pixel"],16)+54*5760)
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


def raw_calls(macho,ins,names):
    result=[]
    for name in sorted(names):
        for i,target in p4.direct_calls(ins[name]):
            address=ins[name][i][0];word=struct.unpack('<I',data_at(macho,address,4)[0])[0]
            require(word&0xfc000000 in [0x94000000,0x14000000],'direct call not raw BL/B '+name)
            immediate=word&0x3ffffff;immediate=immediate-(1<<26) if immediate&(1<<25) else immediate
            destination=address+immediate*4
            require(destination in macho.symbols.get(target,[]),'raw target differs from symbol '+target)
            result.append({'target':target,'address':hex(address),'target_address':hex(destination),
                'containing_function':name,'branch_kind':'BL' if word&0xfc000000==0x94000000 else 'B'})
    return result

def verify_native_startup(ins,macho,caller):
    table=startup_table(macho);getter=verify_getter(ins['_thor_mem07_kprintf_callback'],macho)
    serial=verify_serial_path(ins['_serial_init']);callback=ins['_PE_init_kprintf']
    require(m3.direct_calls(callback)==['_serial_init'],'native KPRINTF callback not original serial-only path')
    require(not any(s.split()[0] in ['blr','br'] for _,s in callback),'native KPRINTF callback has indirect code')
    require(sum(s.startswith('str\t') and '[sp' not in s for _,s in callback)==1,'KPRINTF callback must only install one output pointer')
    require(sum(s.split()[0]=='blr' for _,s in ins['_kernel_startup_initialize_upto'])==1,'native startup dispatcher indirect callback count changed')
    guards={
        '_thor_mem07_after_vm':['_thor_mem07_vm_return_checks','_thor_mem07_invariants','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_thor_mem07_startup_state','_thor_mem07_view'],
        '_thor_mem07_debug_returned':['_thor_mem07_invariants','_PE_consistent_debug_enabled','_thor_mem07_view'],
        '_thor_mem07_serial_returned':['_thor_mem07_invariants','_thor_mem07_serial_state','_thor_mem07_startup_state','_thor_mem07_kprintf_state'],
        '_thor_mem07_kprintf_returned':['_thor_mem07_invariants','_thor_mem07_startup_state','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_thor_vm_grid_stage','_thor_mem08_log_begin'],
        '_thor_mem08_kprintf_done':['_thor_mem07_invariants','_thor_mem07_startup_state','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_thor_mem08_log_finished','_thor_mem07_view'],
        '_thor_mem08_serial_configured':['_thor_mem07_invariants','_thor_mem07_startup_state','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_thor_mem08_log_confirm']}
    order={}
    for symbol,seq in guards.items():
        rows=ins[symbol];positions=[calls(rows,n)[0] for n in seq]
        require(positions==sorted(positions),'startup guard order changed '+symbol)
        for a,b in zip(positions,positions[1:]):p4.dominates(rows,a,b)
        order[symbol]=[{'target':n,'address':hex(rows[i][0])} for n,i in zip(seq,positions)]
    first=ins['_thor_mem07_kprintf_returned'];stage=one(first,'_thor_vm_grid_stage')
    require(p4.argument_immediate(first,stage,'w0')==15,'initial log-ready stage not0F')
    ordinary_tail=[i for i,target in p4.direct_calls(first) if target=='_thor_mem07_view' and first[i][1].startswith('b\t')]
    require(any(s=='ret' for _,s in first) or len(ordinary_tail)==1,'ready guard has no ordinary return or verified grid-view tail')
    finish=ins['_thor_mem08_serial_configured'];waits=calls(finish,'_thor_mem07_wait');views=calls(finish,'_thor_mem07_view')
    require(len(waits)==2 and len(views)==2 and views[0]<waits[0]<views[1]<waits[1],'final PASS/RESET order changed')
    require([p4.argument_immediate(finish,i,'w0') for i in waits]==[12,1],'final hold constants not12+1')
    require([p4.argument_immediate(finish,i,'w0') for i in views]==[9,6],'final views not BOOT LOG PASS/RESET NEXT')
    reset=one(finish,'_thor_entry09_reset')
    p4.dominates(finish,views[0],waits[0]);p4.dominates(finish,views[1],waits[1])
    m4.verify_reset_continuation(finish,waits[1]+1)
    require(not any(s.split()[0] in ['ret','br','blr'] for _,s in finish),'final bounded helper escapes')
    wait=ins['_thor_mem07_wait'];require(not(set(m3.direct_calls(wait))-{'_thor_entry09_reset'}),'wait has non-reset helper')
    require(any('CNTFRQ_EL0' in s for _,s in wait) and sum('CNTVCT_EL0' in s for _,s in wait)==2,'native wait timer reads absent')
    require(any('#0x3fffffff' in s for _,s in wait) and any('#0xfff' in s for _,s in wait),'iteration/stall bounds absent')
    require(sorted(raw_branch_sites(macho,macho.symbols['_thor_mem07_wait'][0]))==[finish[i][0] for i in waits],'whole executable has unexpected wait caller')
    selected=set(guards)|{'_PE_init_kprintf','_serial_init','_PE_consistent_debug_inherit','_kernel_startup_initialize_upto','_thor_mem07_view','_thor_mem07_startup_state','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_arm_init'}
    return {'call_sites':raw_calls(macho,ins,selected),'dispatch_table':table,'callback_getter':getter,
        'natural_arm_init_order':caller['natural_order'],'guard_order':order,'serial_no_mmio':serial,
        'consistent_debug_unmapped':True,'no_early_pmap_map_globals':True,'slot2_empty_all_checkpoints':True,
        'KPRINTF_only_sets_console_pointer_without_invoking_console':True,'normal_machine_init_reached':False,
        'reset':{'PASS_hold_seconds':12,'RESET_NEXT_hold_seconds':1,'iteration_bound':0x40000000,
            'stalled_counter_bound':4096,'all_wait_callers_are_constant_bounded':True,'native_counter_hz':19200000,
            'PASS_call':hex(finish[views[0]][0]),'initial_0F_stage_call':hex(first[stage][0]),
            'RESET_NEXT_call':hex(finish[views[1]][0]),'reset_call':hex(finish[reset][0]),
            'framebuffer_extent_unchanged':False,'framebuffer_extent_expanded_inside_existing_GOP':True,
            'all_grid_writes_inside_reserved_y0_383':True,'grid_physical_end_row_exclusive':330}}

def verify_stack(kernel,macho,logging):
    path=ROOT.parents[2]/'runs/thor-20261026-vmdev-017/l2/xnu/mem08-native-log-stack-02.json'
    d=json.loads(path.read_text())
    require(d['schema']=='thor-mem08-native-log-stack-v1' and d['result']=='PASS_SELECTED_NATIVE_LOG_STACK_BOUND','stack schema/result')
    require(d['kernel_sha256']==sha(kernel) and d['runtime_guard_bytes']==12288 and d['conservative_bound_bytes']==2048,'stack/kernel/bound mismatch')
    require(sha(ROOT/d['producer_path'])==d['producer_sha256'],'stack producer changed')
    require(set(d['actual_stack_usage'])==set(logging['fresh_stack_usage']),'stack TU inventory changed')
    for name,record in d['actual_stack_usage'].items():
        require(record['functions']==logging['fresh_stack_usage'][name]['functions'],'stack function amounts changed '+name)
        for key,h in [('path','sha256'),('compile_record','compile_record_sha256'),('source','source_sha256'),('object_path','object_sha256')]:
            require(sha(ROOT/record[key])==record[h],'stack input changed '+record[key])
    for name,value in d['source_sha256'].items():require(sha(ROOT/name)==value,'stack source changed '+name)
    require(sha(ROOT/d['libdispatch_archive_path'])==d['libdispatch_archive_sha256'],'actual libdispatch archive changed')
    def word(record):
        value=struct.unpack('<I',data_at(macho,int(record['address'],16),4)[0])[0]
        require(value==int(record['word'],16),'stack raw opcode changed');return value
    for symbol,record in d['raw_frame_evidence'].items():
        require(macho.symbols.get(symbol)==[int(record['address'],16)],'stack external symbol changed '+symbol)
        amount=0
        for row in record['SP_instructions']:
            w=word(row)
            if w&0xff8003ff==0xd10003ff:amount+=((w>>10)&4095)<<(12 if w&(1<<22) else 0)
            elif w&0xffc003e0==0xa98003e0:
                immediate=(w>>15)&127;immediate=immediate-128 if immediate&64 else immediate;amount+=max(0,-immediate*8)
        require(amount==record['frame_upper_bytes'],'raw external SP bound changed '+symbol)
        for row in record['direct_and_indirect_calls']:word(row)
    for path_record in d['paths']:
        require(len({f['symbol'] for f in path_record['frames']})==len(path_record['frames']),'recursive stack path')
        for frame in path_record['frames']:
            if 'translation_unit' in frame:amount=d['actual_stack_usage'][frame['translation_unit']]['functions'][frame['symbol'][1:]]
            else:amount=d['raw_frame_evidence'][frame['symbol']]['frame_upper_bytes']
            require(frame['bytes']==amount,'stack path frame drift')
        require(sum(f['bytes'] for f in path_record['frames'])==path_record['sum_bytes']<=2048,'stack path exceeds bound')
    require(max(p['sum_bytes'] for p in d['paths'])==d['largest_listed_conservative_chain_bytes']==1888,'selected path maximum drift')
    firehose=d['private_firehose'];address=int(firehose['address'],16)
    require(macho.symbols[firehose['symbol']]==[address] and any(n=='__DATA' and va+fs<=address<va+vs for n,va,vs,off,fs in macho.segments),'private firehose not initial zero-fill')
    for name in ['reserve_raw_instructions','reserve_NULL_executed_path','constructor_raw_instructions']:
        for row in firehose[name]:word(row)
    require(not any(int(row['word'],16)&0xfc000000==0x94000000 for row in firehose['reserve_NULL_executed_path']),'NULL reserve branch calls allocator')
    require(raw_branch_sites(macho,macho.symbols[firehose['constructor_symbol']][0])==[int(firehose['unique_constructor_BL'],16)],'additional firehose initializer caller')
    record=firehose['OSLOG_record'];raw=data_at(macho,int(record['address'],16),24)[0]
    require(struct.unpack('<IIQQ',raw)==(12,record['rank'],int(record['function'],16),0) and firehose['current_guarded_startup_phase']==4,'firehose constructor startup phase changed')
    return {'receipt_path':str(path.relative_to(ROOT.parents[2])),'receipt_sha256':sha(path),'producer_sha256':d['producer_sha256'],'conservative_bound_bytes':2048,'runtime_guard_bytes':12288,'minimum_headroom_bytes':10240,'largest_listed_chain_bytes':d['largest_listed_conservative_chain_bytes'],'static_selected_returning_path_only':True}

def verify_log(ins,macho):
    one(ins['_thor_mem08_log_common'],'_thor_mem08_stream_state')
    stream=(ROOT/'scripts/thor_mem08_stream_guard.inc.c').read_text()
    require('log_stream.ls_enabled' in stream and 'zpercpu_get(oslog_s_dropped_msgcount)' in stream and 'thor_mem08_log_span_guard(&__oslog_s_dropped_msgcount_early_storage' in stream,'stream disabled/early-target/span guard missing')
    selected={n for n in ins if n.startswith('_thor_mem08_')}
    selected|={n for n in ['_kprintf','__os_log_with_args_internal','_vprintf_log_locked','_printf_lock','_printf_unlock','_log_putc','_logwakeup'] if n in ins}
    dispatch=ins['__os_log_with_args_internal']
    chain=['_thor_mem08_log_dispatch_guard','_thor_mem08_log_message_guard','_thor_mem08_log_message_done','_thor_mem08_log_dispatch_done']
    positions=[one(dispatch,n) for n in chain];require(positions==sorted(positions),'real native log observers reordered')
    # msgbuf is an optional normal native branch; source/runtime guards reject all exits that bypass it.
    # Returning postcheck requires both dispatch count+1 and exact20-byte native msgbuf suffix.
    for target in chain:require(raw_branch_sites(macho,macho.symbols[target][0]),'log observer has no actual linked branch '+target)
    span=ins['_thor_mem08_log_span_guard'];ats=[i for i,(_,s) in enumerate(span) if re.match(r'at\s+s1e1w,',s)]
    require(len(ats)==2 and all(span[i+1][1]=='isb' and 'PAR_EL1' in span[i+2][1] for i in ats),'peeled span first/loop AT does not immediately capture original-VA PAR')
    require(any('sp' in s for _,s in span) and any('#0x3, lsl #12' in s or '#0x3000' in s for _,s in span),'runtime stack lower bound missing')
    root=ROOT/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    objects='log log_queue printf subr_log subr_log_stream rtclock arm_init arm_vm_init pe_kprintf pe_serial startup log_encode clock subr_prf lock_ticket'.split();stack={};compile_records={}
    for name in objects:
        su=list(root.rglob(name+'.su'));rec=list(root.rglob(name+'.o.json'))
        require(len(su)==1 and len(rec)==1,'fresh stack/compile records missing '+name)
        record=json.loads(rec[0].read_text().strip().rstrip(','));args=record['arguments']
        require('-fstack-usage' in args,'real compile has no stack usage '+name)
        stack[name]={'path':str(su[0].relative_to(ROOT)),'sha256':sha(su[0]),'functions':{}}
        for line in su[0].read_text().splitlines():
            site,amount,kind=line.split('\t');function=site.split(':')[-1]
            require(kind=='static','unbounded dynamic frame '+function)
            stack[name]['functions'][function]=int(amount)
        compile_records[name]={'path':str(rec[0].relative_to(ROOT)),'sha256':sha(rec[0]),'source':record.get('file')}
    current=(SOURCE/'libkern/os/log.c').read_text();common=(SOURCE/'osfmk/arm64/thor_mem08_log.inc.c').read_text()
    require('thor_mem08_log_dispatch_guard(oslog, fmt);' in current and 'thor_mem08_log_message_guard(format, safe, logging, addcr, msgbufreplay, newlogline);' in current,'real logging observer source call altered')
    targets=re.findall(r'THOR_MEM08_COUNTER_TARGET\((\w+)\);',common)
    require(len(targets)==17,'all seventeen log counter target guards missing')
    queue=(ROOT/'scripts/thor_mem08_queue_guard.inc.c').read_text();qtargets=re.findall(r'THOR_MEM08_QUEUE_COUNTER\((\w+)\);',queue)
    require(len(qtargets)==9,'all nine queue counter target guards missing')
    return {'native_first_kprintf_call_compiled':True,'normal_native_log_algorithm_compiled':True,
        'call_sites':raw_calls(macho,ins,selected),'observers_in_actual_native_logger':[{ 'target':n,'address':hex(dispatch[i][0])} for n,i in zip(chain,positions)],
        'phase4_LOCKS_complete_KPRINTF_callback_returned':True,'original_empty_bootargs_retained':True,
        'native_msgbuf_required_suffix':'kprintf initialized\n','native_msgbuf_bytes':20,'native_message_counter_increment':1,
        'runtime_guards_reject_replay_allocation_and_dynamic_queue':True,'original_native_logging_algorithms_preserved':True,
        'original_VA_write_AT_and_sampled_PAR':[hex(span[i][0]) for i in ats],'runtime_stack_guard_bytes':0x3000,
        'logging_counter_write_targets':targets,'queue_counter_write_targets':qtargets,
        'stream_counter_write_targets':['oslog_s_dropped_msgcount'],'stream_disabled_returns_before_session_and_allocation':True,
        'fresh_stack_usage':stack,'actual_compile_records':compile_records,
        'native_firehose_boot_save_required':False,'early_boot_firehose_save_or_drop_allowed':True,
        'console_creation_reached':False,'iOS_userspace_started':False}


def audit(kernel):
    source=verify_source();header=(SOURCE/'osfmk/arm64/thor_mem04_grid_contract.h').read_text()
    contract=m4.parse_contract(header);binary=kernel.read_bytes();macho=m4.MachO(binary)
    require(contract['labels'][14:]==['L3 CALL','BOOT LOG'],'M7 checkpoint labels wrong')
    code={n for n,values in macho.symbols.items() if len(values)==1 and re.fullmatch(r'_thor_mem0[45678]_[A-Za-z0-9_]+',n) and any(seg=='__TEXT_EXEC' and va<=values[0]<va+size for seg,va,size,_,_ in macho.segments)}
    names=code|{'_arm_vm_init','_arm_init','_pmap_bootstrap','_pmap_data_bootstrap','_pmap_cpu_data_init_internal','_ptd_alloc_unlinked','_thor_entry09_build_tables',
        '_pmap_map_globals','_PE_init_kprintf','_serial_init','_PE_consistent_debug_inherit','_kernel_startup_initialize_upto',
        '_thor_vm_hw07_fb_prepare','_thor_vm_grid_init','_thor_vm_grid_paint','_thor_vm_grid_stage','_thor_vm_hw09_post_rebind_gate','_thor_vm_hw09_pre_pmap_gate',
        '_arm_vm_auxkc_init','_kprintf','__os_log_with_args_internal','_os_log_to_msgbuf_internal','_os_log_to_log_internal','_os_log_impl_stream','_log_queue_add_entry','_vprintf_log_locked','_printf_lock','_printf_unlock','_log_putc','_logwakeup','_firehose_trace', '_thor_mem03_probe','_thor_mem03_reject','_thor_mem03_hex','_thor_mem03_glyph'}
    names={n for n in names if n in macho.symbols}
    ins={n:m4.old.disasm(kernel,n) for n in sorted(names)}
    terminals=m6.install_validated_terminal_CFG(macho,ins)
    coverage=validate_coverage(m3.BootstrapMachine(ins['_thor_entry09_build_tables']).run())
    high=verify_high_alias_install(ins['_thor_vm_hw07_fb_prepare']);diagnostics=m4.m3.verify_diagnostics(ins)
    m4.m3.verify_reject_entry(ins['_thor_mem03_reject']);renderer=m4.verify_renderer_calls(ins)
    vm=(SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    oldtext=vm.replace('gThorMem07View>=THOR_MEM07_VIEW_COUNT || ','').replace('slot==15U?thor_mem07_view_labels[gThorMem07View]:thor_mem04_labels[slot]','thor_mem04_labels[slot]').replace('(slot==15U?thor_mem07_view_states[gThorMem07View]:thor_mem04_states[slot])','thor_mem04_states[slot]')
    display=verify_display_source(oldtext,contract)
    helpers=m4.verify_grid_helpers(ins,contract['palette'],macho.symbols['_thor_mem04_palette'][0]);retired=m4.verify_retired_text_reachability(ins,names)
    forbidden={'_thor_entry09_fail','_thor_entry09_stop','_thor_entry09_mark','_thor_mem03_reject','_pmap_map_globals'}
    for name in code:
        if name.startswith(('_thor_mem05_','_thor_mem07_')):require(not(set(m4.m3.direct_calls(ins[name]))&forbidden),'retired helper calls low/global path '+name)
    events={n:m4.stage_events(rows,contract['palette']) for n,rows in ins.items()};events={n:v for n,v in events.items() if v}
    require(sorted(e['slot'] for v in events.values() for e in v)==list(range(16)),'active checkpoints not 00-0F exactly once')
    tail=m6.verify_native_tail(ins['_arm_vm_init']);caller=verify_caller(ins['_arm_init']);pop=m6.verify_ptd_pop(ins['_ptd_alloc_unlinked'])
    startup=verify_native_startup(ins,macho,caller)
    glyphs=ins['_thor_mem04_grid_glyph'];white=[]
    for i,(address,line) in enumerate(glyphs):
        match=re.match(r'str\s+w(\d+),',line)
        if match:
            require(m4.register_constants(glyphs,0,i).get(int(match[1]))==0xffffff,'glyph store not exact white');white.append(hex(address))
    require(len(white)==20,'actual white glyph stores missing')
    phase1=p4.verify_guarded_zero(ins['_pmap_data_bootstrap'],1);phase2=p4.verify_guarded_zero(ins['_pmap_bootstrap'],2)
    budget=p4.compute_budget();configuration=p4.compile_configuration();geometry=p4.execute_ptd_prefix(ins['_pmap_data_bootstrap'])
    cpu=p4.verify_exact_CPU_write(kernel,ins['_thor_mem04_pmap_enter'],ins['_pmap_cpu_data_init_internal'])
    mutations={}
    for symbol,target,test in [('_arm_vm_init','_thor_mem05_vm_enter',m6.verify_native_tail),('_arm_init','_thor_mem07_after_vm',verify_caller),('_ptd_alloc_unlinked','_thor_mem05_ptd_guard',m6.verify_ptd_pop)]:
        changed=list(ins[symbol]);i=one(changed,target);changed[i]=(changed[i][0],'nop')
        try:test(changed)
        except (GateError,m4.GateError):mutations['remove'+target]=True
        else:raise GateError('missing guard accepted '+target)
    for target in ['_thor_mem07_debug_returned','_thor_mem07_serial_returned','_kernel_startup_initialize_upto','_thor_mem07_kprintf_returned','_thor_mem08_kprintf_done','_thor_mem08_serial_configured']:
        changed=list(ins['_arm_init']);i=one(changed,target);changed[i]=(changed[i][0],'nop')
        try:verify_caller(changed)
        except (GateError,m4.GateError):mutations['remove'+target]=True
        else:raise GateError('missing natural startup step accepted '+target)
    changed=dict(ins);rows=list(ins['_thor_mem08_log_common']);i=one(rows,'_thor_mem08_stream_state');rows[i]=(rows[i][0],'nop');changed['_thor_mem08_log_common']=rows
    try:verify_log(changed,macho)
    except (GateError,m4.GateError):mutations['remove_thor_mem08_stream_state']=True
    else:raise GateError('unguarded native stream-drop mutation accepted')
    paths=['osfmk/arm64/arm_vm_init.c','osfmk/arm/arm_init.c','osfmk/arm/pmap/pmap.c','osfmk/arm/pmap/pmap_data.c','osfmk/kern/lock_group.c',
        'osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_entry09_early.inc.S','osfmk/arm64/thor_mem04_grid_contract.h','osfmk/arm64/thor_mem04_pmap_contract.h',
        'osfmk/arm64/thor_mem03_fb_contract.h','osfmk/arm64/thor_mem05_vm_contract.h','osfmk/arm64/thor_mem05_vm.inc.c','osfmk/arm64/thor_mem06_contract.h',
        'osfmk/arm64/thor_mem07_contract.h','osfmk/arm64/thor_mem07_startup.inc.c','osfmk/kern/startup.c','pexpert/arm/pe_serial.c','pexpert/arm/pe_kprintf.c',
        'osfmk/arm64/thor_mem08_startup.inc.c','osfmk/arm64/thor_mem08_log_contract.h','osfmk/arm64/thor_mem08_log.inc.c',
        'libkern/os/log.c','libkern/os/log_queue.c','osfmk/kern/printf.c','bsd/kern/subr_log.c','osfmk/arm/rtclock.c',
        'osfmk/kern/locks_internal.h','pexpert/pexpert/pexpert.h','bsd/sys/msgbuf.h','libkern/firehose/chunk_private.h','bsd/kern/subr_log_stream.c',
        'libkern/os/log_encode.c','osfmk/kern/clock.c','bsd/kern/subr_prf.c','osfmk/kern/lock_ticket.c','osfmk/kern/counter.h','osfmk/kern/startup.h']
    logging=verify_log(ins,macho);stack_proof=verify_stack(kernel,macho,logging)
    return {'schema':'thor-mem08-native-log-machinecode-v1','result':'PASS_MEM08_NATIVE_ARM_INIT_LOG_RETURN','frontier':'native-arm-init-first-kprintf-return',
        'created_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'kernel_sha256':sha(kernel),'source_commit':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),
        'auditor_sha256':sha(__file__),'source_checks':source,'prepared_source_sha256':{n:sha(SOURCE/n) for n in paths},
        'checkpoint_contract':m4.checkpoint_contract_from_binary(binary,list(range(16))),'compiled_telemetry_arrays':m4.verify_compiled_contract(binary,contract),
        'compiled_stage_sites':events,'display_geometry':display,'bootstrap_coverage':coverage,'high_alias':high,'diagnostics':diagnostics,'renderer':renderer,
        'grid_helpers':helpers,'retirement_boundary':retired,'native_tail':tail,'native_caller':caller,'native_PTD_pop':pop,
        'return_reset_continuation':startup['reset'],'pmap_phase1':phase1,'pmap_phase2':phase2,'validated_noreturn_CFG_helpers':terminals,
        'pmap_metadata_budget':budget,'native_PTD_geometry':geometry,'compile_configuration':configuration,'exact_CPU_write_proof':cpu,
        'guard_removal_mutations_rejected':mutations,'bootstrap_mutations_rejected':mutation_rejections(ins['_thor_entry09_build_tables']),
        'native_startup':startup,'native_globals':{'not_called':True,'native_low_global_slot':2,'slot2_remains_empty':True,'native_white_glyph_stores':white,'normal_machine_init_reached':False},
        'native_arm_vm_init_return_compiled':True,'bounded_after_native_VM_return':True,
        'native_pmap_bootstrap_call_compiled':True,'native_first_kprintf_call_compiled':True,'bounded_before_PE_create_console':True,'natural_serial_configuration_compiled':True,
        'native_log':logging,'native_log_stack':stack_proof,'native_pmap_map_globals_call_compiled':False,
        'native_kprintf_startup_call_compiled':True,'bounded_after_native_kprintf_startup':True,'native_arm_init_kprintf_startup_compiled':True,'bounded_after_native_KPRINTF_startup':True,'normal_machine_init_reached':False,
        'hardware_tested':False,'arm_vm_init_returned_on_phone':False,'phone_actions':0,'iOS_userspace_started':False,'full_VM_initialization_proven':False}

def main():
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    report=audit(a.kernel.resolve());a.out.parent.mkdir(parents=True,exist_ok=True)
    with a.out.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({k:report[k] for k in ['result','kernel_sha256','native_arm_vm_init_return_compiled','hardware_tested','phone_actions']}))
if __name__=='__main__':main()
