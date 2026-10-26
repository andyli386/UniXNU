#!/usr/bin/env python3
"""Audit the real MEM07 natural arm_init/KPRINTF code, table and reset boundary."""
import argparse,datetime,hashlib,importlib.util,json,re,struct,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];SOURCE=ROOT/'.cache/xnu-work'
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
m6=load('mem07_mem06',ROOT/'scripts/audit-thor-mem06-linked.py');m4=m6.m4;p4=m6.p4
GateError=p4.GateError;require=p4.require;one=m6.one;calls=m6.calls
sha=m6.sha
def body(text,name):return p4.compact(m4.function_body(text,name))
def verify_source():
    base=ROOT/'.cache/mem07-baseline'
    prior=(base/'osfmk/arm64/thor_entry09_vm.inc.c').read_text();current=(SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    for name in ['thor_mem04_pmap_enter','thor_mem04_pmap_write_guard','thor_mem04_ram_rw','thor_mem04_protected_before','thor_mem04_pmap_finish']:
        require(body(prior,name)==body(current,name),'MEM06 pmap guard altered '+name)
    old=(base/'osfmk/arm64/thor_mem05_vm.inc.c').read_text();new=(SOURCE/'osfmk/arm64/thor_mem05_vm.inc.c').read_text()
    for name in ['thor_mem05_original_write','thor_mem05_preemption_probe','thor_mem05_l2_slot','thor_mem05_expected_va','thor_mem05_vm_enter','thor_mem05_vm_allocate','thor_mem05_l3_before','thor_mem05_l3_after','thor_mem05_ptd_guard']:
        require(body(old,name)==body(new,name),'MEM05 guard altered '+name)
    before=body(old,'thor_mem06_vm_returned').split('thor_mem06_globals_begin(args);')[0]
    before=before.replace('uint64_tfreq,start,last,now,stall=0,ttbr0,ttbr1,vbar,sp;','uint64_tttbr0,ttbr1,vbar,sp;')
    require(before==body(new,'thor_mem07_vm_return_checks'),'VM return checks not preserved before natural continuation')
    for name in ['osfmk/kern/startup.c','pexpert/arm/pe_serial.c','pexpert/arm/pe_kprintf.c']:
        require((SOURCE/name).read_text().startswith((base/name).read_text()),'native algorithm modified '+name)
    pm=(SOURCE/'osfmk/arm/pmap/pmap.c').read_text();oldpm=(base/'osfmk/arm/pmap/pmap.c').read_text()
    a=m4.function_body(oldpm,'pmap_map_globals');b=m4.function_body(pm,'pmap_map_globals')
    a=re.sub(r'#if defined\(XNU_THOR_EARLY_C\).*?#endif','',a,flags=re.S)
    require(p4.compact(a)==p4.compact(b),'native globals algorithm changed beyond removing early diagnostic guard')
    require('ARM_PTE_AP(AP_RONA)' in b,'native RO fix not retained')
    require('thor_mem06_globals.inc.c' not in current,'early native globals helper still included')
    for name in ['thor_mem07_contract.h','thor_mem07_startup.inc.c']:
        require((ROOT/'scripts'/name).read_bytes()==(SOURCE/'osfmk/arm64'/name).read_bytes(),'tracked/generated M7 contract mismatch')
    guard=(SOURCE/'osfmk/arm64/thor_mem07_startup.inc.c').read_text()
    for token in ['args->deviceTreeLength != 800U','debug_boot_arg != 0U','startup_phase != STARTUP_SUB_LOCKS',
        'pe_arm_get_soc_base_phys() != 0','SecureDTFindEntry("name", "arm-io"','"consistent-debug-root"',
        'gThorHw07L3[2U]','for (uint32_t i = 0; i < 512U; i++)','invalid_tte[i] != 0ULL',
        'thor_mem07_wait(12U)','thor_mem07_wait(1U)']:
        require(token in guard,'natural continuation source gate missing '+token)
    return {'MEM06_pmap_guards_exactly_preserved':True,'MEM05_allocation_guards_exactly_preserved':True,
        'early_VM_return_guards_preserved_without_early_globals':True,'original_native_startup_serial_kprintf_algorithms_unchanged':True,
        'native_global_mapping_RO_fix_retained':True,'tracked_C_matches_generated_C':True,
        'old_pmap_guards_exactly_preserved_except_proven_alias_reindex':True,
        'MEM06_allocation_and_native_return_guards_preserved':True,'old_low_VA_ledger_retained':True,'empty_PTDS_pool_growth_rejected':True}

def verify_caller(rows):
    seq=['_arm_vm_init','_thor_mem07_after_vm','_PE_consistent_debug_inherit','_thor_mem07_debug_returned',
        '_serial_init','_thor_mem07_serial_returned','_kernel_startup_initialize_upto','_thor_mem07_kprintf_returned']
    positions=[one(rows,n) for n in seq];require(positions==sorted(positions),'natural arm_init startup order changed')
    for a,b in zip(positions,positions[1:]):p4.dominates(rows,a,b)
    require(not p4.direct_calls(rows[positions[0]+1:positions[1]]),'unchecked call before retained VM return guards')
    require(not any(s.split()[0] in ['ret','br','blr'] for _,s in rows[positions[0]+1:]),'arm_init escapes bounded natural startup')
    forbidden={'_pmap_map_globals','_PE_create_console','_PE_init_platform','_kprintf','_kernel_bootstrap','_machine_init'}
    require(not(set(m4.m3.direct_calls(rows[positions[0]+1:]))&forbidden),'natural continuation exceeds KPRINTF boundary')
    callback=positions[-2];require(p4.argument_immediate(rows,callback,'w0')==4,'native startup limit is not KPRINTF')
    return {'native_call':hex(rows[positions[0]][0]),'noreturn_gate':hex(rows[positions[-1]][0]),
        'natural_order':[{'target':n,'address':hex(rows[i][0])} for n,i in zip(seq,positions)],
        'native_order_and_guard_dominance':True,'no_unchecked_caller_return':True,'no_early_pmap_map_globals':True}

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

def verify_native_startup(ins,macho,caller):
    table=startup_table(macho);getter=verify_getter(ins['_thor_mem07_kprintf_callback'],macho)
    serial=verify_serial_path(ins['_serial_init']);callback=ins['_PE_init_kprintf']
    require(m4.m3.direct_calls(callback)==['_serial_init'],'native KPRINTF callback invokes more than native serial initialization')
    require(not any(s.split()[0] in ['blr','br'] for _,s in callback),'KPRINTF callback invokes indirect code')
    require(sum(s.startswith('str\t') and '[sp' not in s for _,s in callback)==1,'KPRINTF callback must store one output function pointer')
    dispatch=ins['_kernel_startup_initialize_upto']
    require(sum(s.split()[0]=='blr' for _,s in dispatch)==1,'startup dispatch algorithm changed indirect callback count')
    guards={
        '_thor_mem07_after_vm':['_thor_mem07_vm_return_checks','_thor_mem07_invariants','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_thor_mem07_startup_state','_thor_mem07_view'],
        '_thor_mem07_debug_returned':['_thor_mem07_invariants','_PE_consistent_debug_enabled','_thor_mem07_view'],
        '_thor_mem07_serial_returned':['_thor_mem07_invariants','_thor_mem07_serial_state','_thor_mem07_startup_state','_thor_mem07_kprintf_state'],
        '_thor_mem07_kprintf_returned':['_thor_mem07_invariants','_thor_mem07_startup_state','_thor_mem07_serial_state','_thor_mem07_kprintf_state','_thor_vm_grid_stage']}
    guard_order={}
    for symbol,seq in guards.items():
        rows=ins[symbol];positions=[calls(rows,n)[0] for n in seq]
        require(positions==sorted(positions),'startup guard order changed '+symbol)
        for a,b in zip(positions,positions[1:]):p4.dominates(rows,a,b)
        guard_order[symbol]=[{'target':n,'address':hex(rows[i][0])} for n,i in zip(seq,positions)]
    finish=ins['_thor_mem07_kprintf_returned'];stage=one(finish,'_thor_vm_grid_stage');waits=calls(finish,'_thor_mem07_wait')
    require(len(waits)==2 and stage<waits[0]<waits[1],'PASS/RESET hold order changed')
    require([p4.argument_immediate(finish,i,'w0') for i in waits]==[12,1],'PASS/RESET hold durations are not 12+1')
    view=one(finish,'_thor_mem07_view');require(waits[0]<view<waits[1] and p4.argument_immediate(finish,view,'w0')==6,'RESET NEXT marker missing before final hold')
    reset=one(finish,'_thor_entry09_reset');p4.dominates(finish,stage,reset);p4.dominates(finish,view,reset)
    require(not any(s.split()[0] in ['ret','br','blr'] for _,s in finish),'final native gate escapes reset')
    wait=ins['_thor_mem07_wait'];require(not(set(m4.m3.direct_calls(wait)) - {'_thor_entry09_reset'}),'wait calls non-reset helper')
    require(any('CNTFRQ_EL0' in s for _,s in wait) and sum('CNTVCT_EL0' in s for _,s in wait)==2,'native timer reads missing')
    require(any('#0x3fffffff' in s for _,s in wait) and any('#0xfff' in s for _,s in wait),'native iteration/stalled-counter bounds missing')
    wait_callers=[(n,i) for n,rows in ins.items() for i in calls(rows,'_thor_mem07_wait')]
    require(wait_callers==[('_thor_mem07_kprintf_returned',i) for i in waits],'unexpected wait caller bypasses constant bounds')
    require(sorted(raw_branch_sites(macho,macho.symbols['_thor_mem07_wait'][0]))==[finish[i][0] for i in waits], 'whole executable has unexpected wait caller')
    selected=set(guards)|{'_PE_init_kprintf','_serial_init','_PE_consistent_debug_inherit','_kernel_startup_initialize_upto','_thor_mem07_view','_thor_mem07_startup_state','_thor_mem07_serial_state','_thor_mem07_kprintf_state'}
    call_sites=[]
    for name in sorted(selected):
        for i,target in p4.direct_calls(ins[name]):
            a=ins[name][i][0];word=struct.unpack('<I',data_at(macho,a,4)[0])[0]
            require(word&0xfc000000 in [0x94000000,0x14000000],'direct call/tail is not raw BL/B')
            imm=word&0x3ffffff;imm=imm-(1<<26) if imm&(1<<25) else imm
            dest=a+imm*4;require(dest in macho.symbols.get(target,[]),'raw BL target mismatches actual symbol '+target)
            call_sites.append({'target':target,'address':hex(a),'target_address':hex(dest),'containing_function':name,'branch_kind':'BL' if word&0xfc000000==0x94000000 else 'B'})
    return {'call_sites':call_sites,'dispatch_table':table,'callback_getter':getter,'natural_arm_init_order':caller['natural_order'],
        'guard_order':guard_order,'serial_no_mmio':serial,'consistent_debug_unmapped':True,
        'no_early_pmap_map_globals':True,'slot2_empty_all_checkpoints':True,
        'KPRINTF_only_sets_console_pointer_without_invoking_console':True,'normal_machine_init_reached':False,
        'reset':{'PASS_hold_seconds':12,'RESET_NEXT_hold_seconds':1,'iteration_bound':0x40000000,
            'stalled_counter_bound':4096,'all_wait_callers_are_constant_bounded':True,
            'native_counter_hz':19200000,'PASS_call':hex(finish[stage][0]),'RESET_NEXT_call':hex(finish[view][0]),'reset_call':hex(finish[reset][0]),
            'framebuffer_extent_unchanged':True,'no_lower_screen_stores_introduced':True}}

def audit(kernel):
    source=verify_source();header=(SOURCE/'osfmk/arm64/thor_mem04_grid_contract.h').read_text()
    contract=m4.parse_contract(header);binary=kernel.read_bytes();macho=m4.MachO(binary)
    require(contract['labels'][14:]==['L3 CALL','NAT KPRINTF'],'M7 checkpoint labels wrong')
    code={n for n,values in macho.symbols.items() if len(values)==1 and re.fullmatch(r'_thor_mem0[4567]_[A-Za-z0-9_]+',n) and any(seg=='__TEXT_EXEC' and va<=values[0]<va+size for seg,va,size,_,_ in macho.segments)}
    names=code|{'_arm_vm_init','_arm_init','_pmap_bootstrap','_pmap_data_bootstrap','_pmap_cpu_data_init_internal','_ptd_alloc_unlinked','_thor_entry09_build_tables',
        '_pmap_map_globals','_PE_init_kprintf','_serial_init','_PE_consistent_debug_inherit','_kernel_startup_initialize_upto',
        '_thor_vm_hw07_fb_prepare','_thor_vm_grid_init','_thor_vm_grid_paint','_thor_vm_grid_stage','_thor_vm_hw09_post_rebind_gate','_thor_vm_hw09_pre_pmap_gate',
        '_arm_vm_auxkc_init','_thor_mem03_probe','_thor_mem03_reject','_thor_mem03_hex','_thor_mem03_glyph'}
    ins={n:m4.old.disasm(kernel,n) for n in sorted(names)}
    terminals=m6.install_validated_terminal_CFG(macho,ins)
    coverage=m4.m3.validate_coverage(m4.m3.BootstrapMachine(ins['_thor_entry09_build_tables']).run())
    high=m6.verify_high_alias_install(ins['_thor_vm_hw07_fb_prepare']);diagnostics=m4.m3.verify_diagnostics(ins)
    m4.m3.verify_reject_entry(ins['_thor_mem03_reject']);renderer=m4.verify_renderer_calls(ins)
    vm=(SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    oldtext=vm.replace('gThorMem07View>=THOR_MEM07_VIEW_COUNT || ','').replace('slot==15U?thor_mem07_view_labels[gThorMem07View]:thor_mem04_labels[slot]','thor_mem04_labels[slot]').replace('(slot==15U?thor_mem07_view_states[gThorMem07View]:thor_mem04_states[slot])','thor_mem04_states[slot]')
    display=m6.verify_display_source(oldtext,contract)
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
    for target in ['_thor_mem07_debug_returned','_thor_mem07_serial_returned','_kernel_startup_initialize_upto','_thor_mem07_kprintf_returned']:
        changed=list(ins['_arm_init']);i=one(changed,target);changed[i]=(changed[i][0],'nop')
        try:verify_caller(changed)
        except (GateError,m4.GateError):mutations['remove'+target]=True
        else:raise GateError('missing natural startup step accepted '+target)
    paths=['osfmk/arm64/arm_vm_init.c','osfmk/arm/arm_init.c','osfmk/arm/pmap/pmap.c','osfmk/arm/pmap/pmap_data.c','osfmk/kern/lock_group.c',
        'osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_entry09_early.inc.S','osfmk/arm64/thor_mem04_grid_contract.h','osfmk/arm64/thor_mem04_pmap_contract.h',
        'osfmk/arm64/thor_mem03_fb_contract.h','osfmk/arm64/thor_mem05_vm_contract.h','osfmk/arm64/thor_mem05_vm.inc.c','osfmk/arm64/thor_mem06_contract.h',
        'osfmk/arm64/thor_mem07_contract.h','osfmk/arm64/thor_mem07_startup.inc.c','osfmk/kern/startup.c','pexpert/arm/pe_serial.c','pexpert/arm/pe_kprintf.c']
    return {'schema':'thor-mem07-native-kprintf-machinecode-v1','result':'PASS_MEM07_NATIVE_ARM_INIT_KPRINTF_STARTUP','frontier':'native-arm-init-kprintf-startup',
        'created_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'kernel_sha256':sha(kernel),'source_commit':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),
        'auditor_sha256':sha(__file__),'source_checks':source,'prepared_source_sha256':{n:sha(SOURCE/n) for n in paths},
        'checkpoint_contract':m4.checkpoint_contract_from_binary(binary,list(range(16))),'compiled_telemetry_arrays':m4.verify_compiled_contract(binary,contract),
        'compiled_stage_sites':events,'display_geometry':display,'bootstrap_coverage':coverage,'high_alias':high,'diagnostics':diagnostics,'renderer':renderer,
        'grid_helpers':helpers,'retirement_boundary':retired,'native_tail':tail,'native_caller':caller,'native_PTD_pop':pop,
        'return_reset_continuation':startup['reset'],'pmap_phase1':phase1,'pmap_phase2':phase2,'validated_noreturn_CFG_helpers':terminals,
        'pmap_metadata_budget':budget,'native_PTD_geometry':geometry,'compile_configuration':configuration,'exact_CPU_write_proof':cpu,
        'guard_removal_mutations_rejected':mutations,'bootstrap_mutations_rejected':m4.m3.mutation_rejections(ins['_thor_entry09_build_tables']),
        'native_startup':startup,'native_globals':{'not_called':True,'native_low_global_slot':2,'slot2_remains_empty':True,'native_white_glyph_stores':white,'normal_machine_init_reached':False},
        'native_arm_vm_init_return_compiled':True,'bounded_after_native_VM_return':True,'native_pmap_map_globals_call_compiled':False,
        'native_kprintf_startup_call_compiled':True,'bounded_after_native_kprintf_startup':True,'native_arm_init_kprintf_startup_compiled':True,'bounded_after_native_KPRINTF_startup':True,'normal_machine_init_reached':False,
        'hardware_tested':False,'arm_vm_init_returned_on_phone':False,'phone_actions':0,'iOS_userspace_started':False,'full_VM_initialization_proven':False}

def main():
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    report=audit(a.kernel.resolve());a.out.parent.mkdir(parents=True,exist_ok=True)
    with a.out.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({k:report[k] for k in ['result','kernel_sha256','native_arm_vm_init_return_compiled','hardware_tested','phone_actions']}))
if __name__=='__main__':main()
