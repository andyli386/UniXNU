#!/usr/bin/env python3
"""MEM04 independent bounded-pmap metadata and linked-control-flow audit.

No device access. Fail closed on unrecognized control-flow/instruction forms.
The separate telemetry gate validates glyphs, palette and framebuffer PTEs.
"""
import argparse, datetime, hashlib, importlib.util, json, re, subprocess
from collections import deque
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'.cache/xnu-work'
DATA_PAGES,TOTAL_PAGES,RAM_BYTES=42,43,64<<20
class GateError(ValueError): pass

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def require(ok,message):
    if not ok: raise GateError(message)
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
old=load('mem04_pmap_disassembler',ROOT/'scripts/audit-thor-hw08-linked.py')

def callee(asm):
    m=re.search(r'\b(?:bl|b)\s+(_[A-Za-z0-9_.$]+)',asm)
    return m.group(1) if m else None

def direct_calls(rows): return [(i,callee(s)) for i,(_,s) in enumerate(rows) if callee(s)]
def calls_to(rows,name): return [i for i,n in direct_calls(rows) if n==name]
def exactly_one(rows,name):
    found=calls_to(rows,name);require(len(found)==1,f'expected one {name}, found {found}');return found[0]

def successors(rows):
    index={a:i for i,(a,_) in enumerate(rows)};edges={}
    for i,(addr,s) in enumerate(rows):
        op=s.split()[0]
        if op in ('ret','br','blr'):
            require(op=='ret','indirect control transfer in audited pmap frontier');edges[i]=[];continue
        if callee(s) in ('_thor_entry09_reset','_panic'):
            edges[i]=[];continue
        is_branch=op=='b' or op.startswith('b.') or op in ('cbz','cbnz','tbz','tbnz')
        target=re.findall(r'0x[0-9a-f]{8,16}',s)
        if is_branch and target:
            dest=int(target[-1],16);require(dest in index,f'CFG escapes at {addr:#x}: {s}')
            edges[i]=[index[dest]]+([i+1] if op!='b' and i+1<len(rows) else [])
        elif op=='b':
            require(callee(s) is not None,f'unknown tail transfer: {s}');edges[i]=[]
        else:edges[i]=[i+1] if i+1<len(rows) else []
    return edges

def reachable(rows,blocked=()):
    edges=successors(rows);seen=set();q=[0];blocked=set(blocked)
    while q:
        i=q.pop()
        if i in seen:continue
        seen.add(i)
        if i not in blocked:q.extend(edges[i])
    return seen

def dominates(rows,guard,target):
    require(target in reachable(rows),'audited write/checkpoint is unreachable')
    require(target not in reachable(rows,[guard]),'checkpoint/write reachable without its guard')

def argument_immediate(rows,index,register):
    # Compiled argument setup is in the same straight-line block before call.
    number=register[1:];aliases={'w'+number,'x'+number}
    for _,s in reversed(rows[max(0,index-18):index]):
        op=s.split()[0]
        if op=='bl' or op=='b' or op.startswith('b.'):break
        operands=[x.strip() for x in s[len(op):].split(',')]
        if operands and operands[0] in aliases:
            m=re.match(r'#(0x[0-9a-f]+|[0-9]+)$',operands[1]) if len(operands)>1 else None
            require(op=='mov' and m is not None,f'non-immediate {register} argument: {s}')
            return int(m.group(1),0)
    raise GateError('missing immediate '+register+' before '+hex(rows[index][0]))

def verify_guarded_zero(rows,phase):
    guard=exactly_one(rows,'_thor_mem04_pmap_write_guard')
    zeros=[i for i,n in direct_calls(rows) if n in ('_bzero','_memset')]
    require(len(zeros)==1,f'expected one direct dynamic clear, found {zeros}')
    require(argument_immediate(rows,guard,'w2')==phase,'wrong metadata-write phase')
    dominates(rows,guard,zeros[0])
    return {'phase':phase,'guard':hex(rows[guard][0]),'dynamic_zero':hex(rows[zeros[0]][0]),'guard_dominates_dynamic_zero':True}

def verify_native_frontier(rows):
    enter=exactly_one(rows,'_thor_mem04_pmap_enter');native=exactly_one(rows,'_pmap_bootstrap');finish=exactly_one(rows,'_thor_mem04_pmap_finish')
    require(enter<native<finish,'native pmap enter/call/finish ordering changed')
    dominates(rows,enter,native);dominates(rows,native,finish)
    after=rows[native+1:finish]
    require(not any(s.split()[0] in ('b','ret','br','blr','cbz','cbnz','tbz','tbnz') or s.split()[0].startswith('b.') for _,s in after),'branch between native pmap return and bounded finish')
    stages=[native+1+i for i,(_,s) in enumerate(after) if callee(s)=='_thor_vm_grid_stage']
    require(len(stages)==1 and argument_immediate(rows,stages[0],'w0')==12,'native pmap return stage12 missing')
    forbidden={'_disable_preemption','_alloc_ptpage','_pmap_map_globals','_thor_entry09_fail','_thor_entry09_stop','_thor_mem03_reject'}
    require(not any(n in forbidden for _,n in direct_calls(rows[native+1:])),'unsafe native tail compiled after bounded pmap frontier')
    require(not any(s.split()[0]=='ret' for _,s in rows[finish+1:]),'arm_vm_init can return after bounded finish')
    return {'native_pmap_calls':1,'enter':hex(rows[enter][0]),'native_call':hex(rows[native][0]),'return_stage12':hex(rows[stages[0]][0]),'bounded_finish':hex(rows[finish][0]),'no_disable_preemption_or_alloc_ptpage_after_return':True}

def body(source,name):
    m=re.search(r'\b'+re.escape(name)+r'\([^;]*?\)\s*\{',source,re.S);require(m is not None,'missing source function '+name)
    start=m.end()-1;depth=0
    for i in range(start,len(source)):
        if source[i]=='{':depth+=1
        elif source[i]=='}':
            depth-=1
            if not depth:return source[start:i+1]
    raise GateError('unclosed source '+name)
def compact(s):return re.sub(r'\s+','',s)

def verify_source_contract():
    vm=(BASE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text();pc=(BASE/'osfmk/arm/pmap/pmap.c').read_text();pd=(BASE/'osfmk/arm/pmap/pmap_data.c').read_text();header=(BASE/'osfmk/arm64/thor_mem04_pmap_contract.h').read_text()
    for key,val in [('DATA_PAGES','42U'),('TOTAL_PAGES','43U'),('ASIDS','2048U'),('RAM_BYTES','(64ULL<<20)')]:
        require('#defineTHOR_MEM04_PMAP_'+key+val in compact(header),'shared pmap budget drift: '+key)
    guard=compact(body(vm,'thor_mem04_pmap_write_guard'))
    for needle in ['gThorMem04PmapWrites!=0','gThorMem04PmapWrites!=1U','phase==1U','phase==2U','end<=first','end>limit','first<base','limit>avail_end','limit<base','base!=gThorEntry09VmReport.final_avail','thor_mem04_ram_rw(pa)','thor_mem04_ram_rw(end-1ULL)','gThorMem04PmapWrites|=1U<<(phase-1U)']:
        require(needle in guard,'metadata state/range contract missing '+needle)
    enter=compact(body(vm,'thor_mem04_pmap_enter'));finish=compact(body(vm,'thor_mem04_pmap_finish'))
    for name in ['pmap-max-asids','pmap-io-ranges','pmap-pv-count','pmap-kern-pv-count','pmap-kern-pv-min']:
        require(name in enter,'unbounded ADT pmap override '+name)
    for needle in ['__builtin_offsetof(cpu_data_t,cpu_pmap_cpu_data.cpu_number)==0x280','&BootCpuData.cpu_pmap_cpu_data.cpu_number','sizeof(BootCpuData.cpu_pmap_cpu_data.cpu_number)','PAGE_SHIFT!=12','first!=gThorEntry09VmReport.final_avail','first<args->topOfKernelData','first<arm_vm_kernelcache_phys_end','avail_end-first<THOR_MEM04_PMAP_TOTAL_PAGES*ARM_PGBYTES']:
        require(needle in enter,'pmap slab preflight missing '+needle)
    require(enter.count('thor_mem04_protected_before(')==5,'args/ADT/bootstrap/stack protection guards missing')
    for needle in ['i<512U','i<THOR_GRID_FB_PAGES','i<THOR_HW07_FB_PAGES','i<THOR_MEM04_PMAP_TOTAL_PAGES','gThorMem04PmapWrites!=3U','avail_start!=gThorMem04PmapEnd','thor_mem04_pmap_native_check(']:
        require(needle in finish,'post-pmap completeness contract missing '+needle)
    for src,phase in [(pd,1),(pc,2)]:
        require('thor_mem04_pmap_write_guard(pmap_struct_start,avail_start,'+str(phase)+'U)' in compact(src),'native metadata hook absent')
        require('#ifXNU_MONITOR||HAS_GUARDED_IO_FILTER||KASAN' in compact(src),'unsupported pmap config not rejected')
    require('#ifXNU_MONITOR||HAS_GUARDED_IO_FILTER||KASAN||PMAP_CS_PPL_MONITOR' in compact(pc),'unreviewed code-signing PPL config allowed')
    require('_Static_assert(MAX_L2_CLINE==6,' in compact(pd),'actual PTD cache-line ABI not fixed')
    require('ptd_per_page!=51U' in compact(pd),'actual 51-PTD result not guarded')
    require('sizeof(pt_desc_t)==64&&sizeof(ptd_info_t)==4&&PT_INDEX_MAX==4' in compact(pd),'PTD type ABI not fixed')
    lock=(BASE/'osfmk/kern/lock_group.c').read_text();lock=compact(body(lock,'thor_mem04_lock_group_budget'))
    for needle in ['startup_phase!=STARTUP_SUB_LOCKS','reserve>1U','cidt_first_free>=1024U','cidt_count>=1024U','cidt_allocator!=NULL','cidt_waiters','lck_grp_table_array0','lck_grp_table_bits0','if(!found)thor_entry09_reset()']:
        require(needle in lock,'implicit lock-group slab grow not excluded '+needle)
    require('gThorMem04LockGroups=thor_mem04_lock_group_budget(1U)' in enter and 'thor_mem04_lock_group_budget(0U)!=gThorMem04LockGroups+1U' in finish,'lock group count budget not consumed exactly once')
    return {'shared_42_plus_1_page_budget':True,'source_phase_masks_and_overflow_checks':True,'all_live_inputs_protected_before_slab':True,'exact_nested_CPU_number_field_write_protected':True,'all512_alias_slots_and335_RW_probes_checked_after_pmap':True,'native_non_MONITOR_configuration_enforced':True}

def compute_budget(page_shift=12,line_shift=6,descriptor=64,info=4,indices=4,asids=2048):
    require(page_shift==12 and line_shift==6 and (descriptor,info,indices,asids)==(64,4,4,2048),'unsupported native pmap ABI')
    page=1<<page_shift;line=1<<line_shift;ptd=(page-(line-1))//(descriptor+info*indices);inc=0
    while True:
        inc+=1;n=ptd+inc;total=((n*descriptor+line-1)&~(line-1))+n*info*indices
        if total>page:break
    ptd+=inc-1;leaf=RAM_BYTES//((page//8)*page);nptds=ptd*((leaf*2)//ptd)+ptd;ptd_pages=nptds//ptd
    metadata=(RAM_BYTES//page)*2+(RAM_BYTES//page)*8+ptd_pages*page;asid_bytes=((asids+63)//64)*8;asid_pages=(asid_bytes+page-1)//page
    require((ptd,ptd_pages,metadata,asid_pages)==(51,2,42*page,1),'independent native metadata budget mismatch')
    return {'PAGE_SHIFT':page_shift,'MAX_L2_CLINE':line_shift,'pt_desc_bytes':descriptor,'ptd_info_bytes':info,'PT_INDEX_MAX':indices,'ptd_per_page':ptd,'PTD_root_pages':ptd_pages,'pp_attr_bytes':32768,'pv_head_bytes':131072,'PTD_root_bytes':ptd_pages*page,'metadata_bytes':metadata,'ASID_bitmap_bytes':asid_bytes,'ASID_alloc_bytes':asid_pages*page,'total_bytes':metadata+asid_pages*page}

def execute_ptd_prefix(rows):
    """Execute the actual native PTD geometry integer prefix with PAGE_SHIFT=12."""
    regs={};index={a:i for i,(a,_) in enumerate(rows)};pc=0;steps=0;comparison=0;page_loaded=False
    def val(x):
        x=x.strip()
        if x.startswith('#'):return int(x[1:],0)
        if x in ('wzr','xzr'):return 0
        return regs.get('x'+x[1:],0)&((1<<32)-1 if x.startswith('w') else (1<<64)-1)
    def put(x,v):regs['x'+x[1:]]=v&((1<<32)-1 if x.startswith('w') else (1<<64)-1)
    while steps<250:
        addr,s=rows[pc];op=s.split()[0];a=[x.strip() for x in s[len(op):].split(',')];pc+=1;steps+=1
        if op in ('sub','add') and a[0].startswith('w'):
            right=val(a[2]);right<<=int(a[3].split('#')[1],0) if len(a)>3 else 0
            put(a[0],val(a[1])+right if op=='add' else val(a[1])-right)
        elif op=='mov':put(a[0],val(a[1]))
        elif op=='movk':
            shift=int(a[2].split('#')[1],0) if len(a)>2 else 0;put(a[0],(val(a[0])&~(65535<<shift))|(val(a[1])<<shift))
        elif op in ('lsl','lsr'):put(a[0],val(a[1])<<val(a[2]) if op=='lsl' else val(a[1])>>val(a[2]))
        elif op=='umull':put(a[0],val(a[1])*val(a[2]))
        elif op=='ldr' and a[0].startswith('w') and not page_loaded:put(a[0],12);page_loaded=True
        elif op=='cmp':comparison=val(a[0])-val(a[1])
        elif op=='b.ls':
            if comparison<=0:pc=index[int(a[0],0)]
        elif op=='str' and a[0].startswith('w'):
            result=val(a[0]);require(page_loaded and result==51,'real native PTD prefix did not produce51')
            return {'actual_integer_instructions':steps,'actual_result_store':hex(addr),'PAGE_SHIFT_input':12,'actual_ptd_per_page':result}
        elif op in ('stp','adrp','add','sub'):pass
        else:raise GateError('unrecognized native PTD geometry instruction '+s)
    raise GateError('native PTD prefix exceeded bound')

def compile_configuration():
    record=ROOT/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/pmap_data.o.json'
    cfg={}
    for name in ('pmap','pmap_data','lock_group'):
        p=record.with_name(name+'.o.json');obj=json.loads(p.read_text().strip().rstrip(','));args=obj['arguments'];joined=' '.join(args)
        require('XNU_THOR_EARLY_C=1' in joined,'pmap native hook not in real compile command: '+name)
        cfg[name+'_compile_record_sha256']=sha(p)
    args=[];skip=False;obj=json.loads(record.read_text().strip().rstrip(','))
    for x in obj['arguments']:
        if skip:skip=False;continue
        if x in ('-o','-MF','-MT','-MQ','-MJ'):skip=True;continue
        if x in ('-c','-g','-MMD','-MD'):continue
        args.append(x)
    out=subprocess.run(args+['-E','-dM'],cwd=obj['directory'],capture_output=True,text=True,timeout=120);require(out.returncode==0,'real pmap preprocessing failed')
    macros=dict(re.findall(r'^#define\s+(\w+)\s+(.*)$',out.stdout,re.M))
    require(macros.get('MAX_L2_CLINE')=='6','real pmap MAX_L2_CLINE is not6')
    require(macros.get('ASID_SHIFT') in ('11','(11)'),'real ASID bitmap budget is not2048')
    for name in ('XNU_MONITOR','HAS_GUARDED_IO_FILTER','KASAN','PMAP_CS_PPL_MONITOR','HAS_16BIT_ASID'):
        require(macros.get(name,'0') in ('0','(0)'),'unsupported native feature '+name)
    dwarf=subprocess.check_output(['xcrun','llvm-dwarfdump','--name=pt_desc','--name=pp_attr_t','--name=cpu_pmap_cpu_data','--name=cpu_number',str(record.with_suffix('').with_suffix('.o'))],text=True,timeout=90)
    require('DW_AT_byte_size\t(0x40)' in dwarf and 'uint16_t' in dwarf,'real pmap DWARF type ABI changed')
    require(re.search(r'DW_AT_name\s+\("cpu_pmap_cpu_data"\).*?DW_AT_data_member_location\s+\(0x0*260\)',dwarf,re.S) is not None,'actual nested CPUData placement changed')
    require(re.search(r'DW_AT_name\s+\("cpu_number"\).*?unsigned int.*?DW_AT_data_member_location\s+\(0x0*20\)',dwarf,re.S) is not None,'actual pmap CPU number member ABI changed')
    cfg.update({'CPU_pmap_cpu_data_offset':608,'CPU_nested_number_offset':32,'CPU_number_store_offset':640,'CPU_number_store_bytes':4,'MAX_L2_CLINE':6,'HAS_16BIT_ASID':0,'ASID_SHIFT':11,'MAX_ASIDS':2048,'non_MONITOR':True,'no_guarded_IO_filter':True,'no_KASAN':True,'DWARF_pt_desc_bytes':64,'DWARF_pp_attr_uint16':True,'DWARF_object_sha256':sha(record.with_suffix('').with_suffix('.o')),'CPP_arguments_sha256':hashlib.sha256(json.dumps({'arguments':args+['-E','-dM'],'cwd':obj['directory']},sort_keys=True,separators=(',',':')).encode()).hexdigest(),'CPP_macro_output_sha256':hashlib.sha256(out.stdout.encode()).hexdigest()});return cfg

def constant_register_at(rows,index,register):
    values={}
    for address,s in rows[:index]:
        op=s.split()[0];a=[x.strip() for x in s[len(op):].split(',')]
        def get(x):
            if x.startswith('#'):return int(x[1:],0)
            if x in ('xzr','wzr'):return 0
            return values.get('x'+x[1:])
        if op=='adrp':
            target=re.search(r';\s*(0x[0-9a-f]+)',s);values[a[0]]=int(target.group(1),16) if target else None
        elif op=='mov':values['x'+a[0][1:]]=get(a[1])
        elif op in ('add','sub'):
            x,y=get(a[1]),get(a[2]);values['x'+a[0][1:]]=None if x is None or y is None else (x+y if op=='add' else x-y)
        elif op=='bl':
            for i in range(19):values['x'+str(i)]=None
        elif op in ('ldr','ldrb','ldrh','ldrsw','mrs','and','orr','eor','ubfx','lsr','lsl','movk'):
            values['x'+a[0][1:]]=None
    value=values.get('x'+register[1:]);require(value is not None,'actual CPU write AT operand is not an audited constant VA');return value

def verify_exact_CPU_write(kernel,enter,native_cpu):
    symbol=subprocess.check_output(['xcrun','llvm-nm','--defined-only',str(kernel)],text=True,timeout=90)
    header=(BASE/'osfmk/arm/cpu_data_internal.h').read_text();require(re.search(r'#define\s+BootCpuData\s+__PERCPU_NAME\(cpu_data\)',header) is not None,'BootCpuData linkage macro changed')
    match=re.search(r'^([a-f0-9]{16})\s+\w\s+_percpu_slot_cpu_data$',symbol,re.M);require(match is not None,'actual BootCpuData perCPU symbol missing')
    expected=int(match.group(1),16)+0x280
    ats=[i for i,(_,s) in enumerate(enter) if re.match(r'at\s+s1e1w,',s)]
    require(len(ats)==1,'expected one exact CPUData original-VA writable AT')
    index=ats[0];operand=enter[index][1].split(',')[-1].strip();actual=constant_register_at(enter,index,operand)
    require(actual==expected,'CPUData writable probe uses alias/wrong field VA')
    require(enter[index+1][1].split()[0]=='isb' and 'PAR_EL1' in enter[index+2][1],'CPUData raw PAR not captured immediately')
    dominates(enter,index,exactly_one(enter,'_thor_vm_grid_stage'))
    stores=[(a,s) for a,s in native_cpu if re.search(r'\bstr\s+w\d+,\s*\[x\d+,\s*#0x280\]',s)]
    require(len(stores)==1 and calls_to(native_cpu,'_current_thread'),'native pmap CPUData store/chain changed')
    return {'nested_member':'cpu_data_t.cpu_pmap_cpu_data.cpu_number','store_offset':640,'store_bytes':4,'actual_native_STRW':hex(stores[0][0]),'actual_native_STRW_instruction':stores[0][1],'actual_original_CPU_VA':hex(actual),'BootCpuData_linkage':'_percpu_slot_cpu_data','cpu_data_header_sha256':sha(BASE/'osfmk/arm/cpu_data_internal.h'),'actual_writable_AT':hex(enter[index][0]),'current_CPUData_exact_VA_write_probe_before_CALL11':True}

def verify_helpers(ins):
    names=['_thor_mem04_ram_rw','_thor_mem04_protected_before','_thor_mem04_pmap_write_guard','_thor_mem04_pmap_enter','_thor_mem04_pmap_finish','_thor_mem04_pmap_native_check','_thor_mem04_lock_group_budget']
    allowed={'_phystokv','_thor_entry09_reset','_SecureDTLookupEntry','_SecureDTGetProperty','_thor_vm_grid_stage','_thor_vm_s1e1r_ok','_thor_hw07_writable_pa','_current_thread','_cpu_number','___ubsan_handle_sub_overflow_minimal'}|set(names)
    callgraph={}
    for name in names:
        rows=ins[name];callgraph[name]=sorted(set(n for _,n in direct_calls(rows)))
        require(set(callgraph[name])<=allowed,'unreviewed helper call '+name+': '+str(set(callgraph[name])-allowed));successors(rows)
    ram=ins['_thor_mem04_ram_rw'];text='\n'.join(s for _,s in ram)
    require(re.search(r'\bat\s+s1e1w',text) is not None and 'PAR_EL1' in text,'normalRAM real writable PAR probe absent')
    enter=ins['_thor_mem04_pmap_enter'];stage=exactly_one(enter,'_thor_vm_grid_stage');require(argument_immediate(enter,stage,'w0')==11,'pmap CALL stage is not11')
    for name,count in [('_thor_mem04_protected_before',5),('_thor_mem04_ram_rw',2),('_SecureDTLookupEntry',1),('_SecureDTGetProperty',5)]:
        require(len(calls_to(enter,name))==count,'pmap preflight actual call set drift '+name)
        dominates(enter,calls_to(enter,name)[-1],stage)
    finish=ins['_thor_mem04_pmap_finish'];stage=exactly_one(finish,'_thor_vm_grid_stage');require(argument_immediate(finish,stage,'w0')==13,'pmap PASS stage is not13')
    for name,count in [('_thor_mem04_pmap_native_check',1),('_thor_hw07_writable_pa',2),('_thor_mem04_ram_rw',1)]:
        require(len(calls_to(finish,name))==count,'pmap postflight actual call set drift '+name);dominates(finish,calls_to(finish,name)[-1],stage)
    require(not any(s.split()[0]=='ret' for _,s in finish),'bounded pmap finish has real return')
    require(calls_to(finish,'_thor_entry09_reset'),'bounded pmap finish lost reset')
    prelock=exactly_one(enter,'_thor_mem04_lock_group_budget');postlock=exactly_one(finish,'_thor_mem04_lock_group_budget')
    require(argument_immediate(enter,prelock,'w0')==1 and argument_immediate(finish,postlock,'w0')==0,'lock-group reserve pre/post phase mismatch')
    dominates(enter,prelock,exactly_one(enter,'_thor_vm_grid_stage'));dominates(finish,postlock,stage)
    require(set(n for _,n in direct_calls(ins['_thor_mem04_lock_group_budget']))<= {'_thor_entry09_reset'},'lock-group budget invokes implicit allocation')
    return {'checked_functions':names,'actual_CALL11_and_PASS13':True,'preflight_protected_object_calls':5,'postflight_alias_RW_loops':2,'bounded_finish_has_no_ret':True,'static_lock_group_slab_budget_checked':True,'helper_callgraph':callgraph}

def audit_pmap(kernel):
    kernel=Path(kernel);source=verify_source_contract();budget=compute_budget();config=compile_configuration()
    names=['_arm_vm_init','_pmap_bootstrap','_pmap_data_bootstrap','_pmap_cpu_data_init_internal','___ubsan_handle_sub_overflow_minimal','_thor_mem04_ram_rw','_thor_mem04_protected_before','_thor_mem04_pmap_write_guard','_thor_mem04_pmap_enter','_thor_mem04_pmap_finish','_thor_mem04_pmap_native_check','_thor_mem04_lock_group_budget']
    ins={name:old.disasm(kernel,name) for name in names}
    phase1=verify_guarded_zero(ins['_pmap_data_bootstrap'],1);phase2=verify_guarded_zero(ins['_pmap_bootstrap'],2)
    prefix=execute_ptd_prefix(ins['_pmap_data_bootstrap']);native=verify_native_frontier(ins['_arm_vm_init']);helpers=verify_helpers(ins)
    cpu=verify_exact_CPU_write(kernel,ins['_thor_mem04_pmap_enter'],ins['_pmap_cpu_data_init_internal']);helpers.update(cpu)
    trap=ins['___ubsan_handle_sub_overflow_minimal'];require(len(trap)==2 and trap[0][1]=='brk\t#0xff00' and trap[1][1]=='ret','unreviewed arithmetic failure runtime')
    helpers['reviewed_overflow_failure_is_BRK_to_stackless_vector_reset']=True
    mutations={}
    for phase,name in [(1,'_pmap_data_bootstrap'),(2,'_pmap_bootstrap')]:
        rows=ins[name];idx=exactly_one(rows,'_thor_mem04_pmap_write_guard');changed=list(rows);changed[idx]=(changed[idx][0],'nop')
        try:verify_guarded_zero(changed,phase)
        except GateError:mutations['remove_phase'+str(phase)+'_write_guard']=True
        else:raise GateError('missing real metadata guard accepted')
    return {'schema':'thor-mem04-bounded-native-pmap-v1','result':'PASS_MEM04_BOUNDED_NATIVE_PMAP_METADATA','kernel_sha256':sha(kernel),'source_checks':source,'native_budget':budget,'actual_native_PTD_geometry':prefix,'actual_compile_configuration':config,'phase1_guarded_zero':phase1,'phase2_guarded_zero':phase2,'native_frontier':native,'helper_proofs':helpers,'fault_injection_rejected':mutations,'bounded_after_pmap_return':True,'arm_vm_init_return_allowed':False,'pmap_map_globals_allowed':False,'hardware_executed':False,'phone_actions':0}

def main():
    p=argparse.ArgumentParser();p.add_argument('--kernel',required=True,type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args();require(not a.out.exists(),'immutable report already exists')
    report=audit_pmap(a.kernel.resolve());report['created_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();report['script_sha256']=sha(Path(__file__))
    with a.out.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps({'result':report['result'],'kernel_sha256':report['kernel_sha256'],'total_metadata_bytes':report['native_budget']['total_bytes']}))
if __name__=='__main__':main()
