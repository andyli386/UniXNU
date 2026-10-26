#!/usr/bin/env python3
"""Independently inspect the linked MEM05 bounded early-VM return, with no phone I/O."""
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
    vm=one(rows,'_arm_vm_init');stop=one(rows,'_thor_mem05_vm_returned')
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

def verify_source():
    base=ROOT/'.cache/mem05-baseline'
    old=(base/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    current=(SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    for name in ['thor_mem04_pmap_enter','thor_mem04_pmap_write_guard',
        'thor_mem04_ram_rw','thor_mem04_protected_before']:
        require(p4.body(old,name)==p4.body(current,name),'MEM04 source guard changed: '+name)
    prefix=p4.body(old,'thor_mem04_pmap_finish').split('/* No return:')[0]
    require(p4.compact(p4.body(current,'thor_mem04_pmap_finish'))==p4.compact(prefix+'}'),
        'MEM04 finish guards differ before the previously bounded stop')
    for name in ['thor_mem05_vm_contract.h','thor_mem05_vm.inc.c']:
        require((SOURCE/'osfmk/arm64'/name).read_bytes()==(ROOT/'scripts'/name).read_bytes(),
            'generated source differs from tracked source: '+name)
    new=(SOURCE/'osfmk/arm64/thor_mem05_vm.inc.c').read_text()
    for needle in ['gThorGridMask != 0x3fffU','gThorGridMask != 0x7fffU',
        'remaining == 0U','head < first','remaining != THOR_MEM05_INITIAL_PTDS - gThorMem05Registered',
        'first_avail != avail_start','thor_mem05_preemption_probe()',
        'gThorMem05Allocated != gThorMem05Registered + 1U']:
        require(needle in new,'post-pmap safety contract missing: '+needle)
    require('if (kva_active) { thor_mem05_vm_allocate(map_static); return; }' in current,
        'pre-switch ledger was not separated from post-pmap allocation')
    return {'old_pmap_guards_exactly_preserved':True,'tracked_C_matches_generated_C':True,
        'old_low_VA_ledger_retained':True,'empty_PTDS_pool_growth_rejected':True}

def audit(kernel):
    source=verify_source()
    header=(SOURCE/'osfmk/arm64/thor_mem04_grid_contract.h').read_text()
    contract=m4.parse_contract(header);binary=kernel.read_bytes();macho=m4.MachO(binary)
    arrays=m4.verify_compiled_contract(binary,contract)
    require(contract['labels'][14:]==['L3 CALL','VM RETURN'] and
        contract['states'][14:]==['CALL','PASS'],'new slots mislabeled')
    code=set()
    for name,addresses in macho.symbols.items():
        if len(addresses)==1 and re.fullmatch(r'_thor_mem0[45]_[A-Za-z0-9_]+',name):
            if any(n=='__TEXT_EXEC' and va<=addresses[0]<va+size for n,va,size,_,_ in macho.segments):
                code.add(name)
    names=code|{'_arm_vm_init','_arm_init','_pmap_bootstrap','_pmap_data_bootstrap',
        '_pmap_cpu_data_init_internal','_ptd_alloc_unlinked','_thor_entry09_build_tables',
        '_thor_vm_hw07_fb_prepare','_thor_vm_grid_init','_thor_vm_grid_paint',
        '_thor_vm_grid_stage','_thor_vm_hw09_post_rebind_gate','_thor_vm_hw09_pre_pmap_gate',
        '_arm_vm_auxkc_init','_thor_mem03_probe','_thor_mem03_reject','_thor_mem03_hex','_thor_mem03_glyph'}
    ins={n:m4.old.disasm(kernel,n) for n in sorted(names)}
    coverage=m4.m3.validate_coverage(m4.m3.BootstrapMachine(ins['_thor_entry09_build_tables']).run())
    high=m4.m3.verify_high_alias_install(ins['_thor_vm_hw07_fb_prepare'])
    diagnostics=m4.m3.verify_diagnostics(ins)
    m4.m3.verify_reject_entry(ins['_thor_mem03_reject'])
    renderer=m4.verify_renderer_calls(ins)
    display=m4.verify_display_source((SOURCE/'osfmk/arm64/thor_entry09_vm.inc.c').read_text(),contract)
    helpers=m4.verify_grid_helpers(ins,contract['palette'],macho.symbols['_thor_mem04_palette'][0])
    retired=m4.verify_retired_text_reachability(ins,names)
    forbidden={'_thor_entry09_fail','_thor_entry09_stop','_thor_entry09_mark','_thor_mem03_reject'}
    for name in code:
        if name.startswith('_thor_mem05_'):
            require(not (set(m4.m3.direct_calls(ins[name]))&forbidden),'low diagnostic after retirement: '+name)
    events={n:m4.stage_events(rows,contract['palette']) for n,rows in ins.items()}
    events={n:v for n,v in events.items() if v}
    require(sorted(e['slot'] for v in events.values() for e in v)==list(range(16)),
        'linked active stages are not exactly 00-0F')
    terminals=install_validated_terminal_CFG(macho,ins)
    tail=verify_native_tail(ins['_arm_vm_init']);caller=verify_caller(ins['_arm_init'])
    pop=verify_ptd_pop(ins['_ptd_alloc_unlinked'])
    finish=ins['_thor_mem05_vm_returned'];stage=one(finish,'_thor_vm_grid_stage')
    require(p4.argument_immediate(finish,stage,'w0')==15,'final returned checkpoint is not 0F')
    bounded=m4.verify_reset_continuation(finish,stage+1)
    require(not any(s.split()[0]=='ret' for _,s in finish),'final gate can return')
    phase1=p4.verify_guarded_zero(ins['_pmap_data_bootstrap'],1)
    phase2=p4.verify_guarded_zero(ins['_pmap_bootstrap'],2)
    budget=p4.compute_budget();configuration=p4.compile_configuration()
    native_geometry=p4.execute_ptd_prefix(ins['_pmap_data_bootstrap'])
    cpu=p4.verify_exact_CPU_write(kernel,ins['_thor_mem04_pmap_enter'],ins['_pmap_cpu_data_init_internal'])
    mutations={}
    for symbol,target in [('_arm_vm_init','_thor_mem05_vm_enter'),('_arm_init','_thor_mem05_vm_returned'),
        ('_ptd_alloc_unlinked','_thor_mem05_ptd_guard')]:
        changed=list(ins[symbol]);i=one(changed,target);changed[i]=(changed[i][0],'nop')
        test={'_arm_vm_init':verify_native_tail,'_arm_init':verify_caller,'_ptd_alloc_unlinked':verify_ptd_pop}[symbol]
        try:test(changed)
        except (GateError,m4.GateError):mutations['remove'+target]=True
        else:raise GateError('missing compiled guard accepted: '+target)
    bootstrap_mutations=m4.m3.mutation_rejections(ins['_thor_entry09_build_tables'])
    return {'schema':'thor-mem05-early-vm-machinecode-v1','result':'PASS_MEM05_BOUNDED_EARLY_VM_RETURN',
        'created_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'kernel_sha256':sha(kernel),
        'source_commit':subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),
        'auditor_sha256':sha(__file__),'source_checks':source,
        'prepared_source_sha256':{name:sha(SOURCE/name) for name in [
            'osfmk/arm64/arm_vm_init.c','osfmk/arm/arm_init.c','osfmk/arm/pmap/pmap.c',
            'osfmk/arm/pmap/pmap_data.c','osfmk/kern/lock_group.c',
            'osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_entry09_early.inc.S',
            'osfmk/arm64/thor_mem04_grid_contract.h','osfmk/arm64/thor_mem04_pmap_contract.h',
            'osfmk/arm64/thor_mem03_fb_contract.h','osfmk/arm64/thor_mem05_vm_contract.h',
            'osfmk/arm64/thor_mem05_vm.inc.c']},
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
        'pmap_map_globals_reached':False,'hardware_tested':False,'arm_vm_init_returned_on_phone':False,
        'phone_actions':0,'iOS_userspace_started':False,'full_VM_initialization_proven':False}

def main():
    p=argparse.ArgumentParser();p.add_argument('--kernel',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();report=audit(a.kernel.resolve());a.out.parent.mkdir(parents=True,exist_ok=True)
    with a.out.open('x') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps({k:report[k] for k in ['result','kernel_sha256','native_arm_vm_init_return_compiled','hardware_tested','phone_actions']}))
if __name__=='__main__':main()
