#!/usr/bin/env python3
"""HW11 enlarged native linked-MMU 4x4 tile/progress proof.

Combines real Mach-O instruction/CFG inspection with explicit geometry
contracts. It never connects to USB or asserts hardware checkpoint success.
"""
import argparse,datetime,hashlib,importlib.util,json,re
from collections import deque
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def load(module_name,path):
    sp=importlib.util.spec_from_file_location(module_name,path)
    m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
    return m

old=load('hw08_asm_check',ROOT/'scripts/audit-thor-hw08-linked.py')
hw09=load('hw09_check',ROOT/'scripts/audit-thor-hw09-linked.py')

SOURCE_CONSTANTS={
 'THOR_GRID_FB_START':'0xb805a000ULL',
 'THOR_GRID_FB_END':'0xb8195000ULL',
 'THOR_GRID_FB_PAGES':'315U',
 'THOR_GRID_L3_START':'0U',
 'THOR_GRID_TOTAL_PIXELS':'(224U * 1440U)',
 'THOR_GRID_TILE_WIDTH':'328U',
 'THOR_GRID_TILE_HEIGHT':'42U',
 'THOR_GRID_TILE_STEP_X':'352U',
 'THOR_GRID_TILE_STEP_Y':'54U',
 'THOR_GRID_TILE_X0':'16U',
 'THOR_GRID_TILE_Y0':'8U',
}
STAGE_COLORS={
 0:('pre-VM setup',0x0000ff00),
 1:('TTBR1 live',0x0000ffff),
 2:('high vector and root checks / CORAL',0x00ff638a),
 3:('high grid VA alias prepared',0x008080ff),
 4:('native TTBR0 empty plus TLBI',0x00ff00ff),
 5:('kva active and pointer stores',0x00ffff00),
 6:('post rebinding EL1 guard passed',0x00ff8000),
 7:('real AuxKC about to execute',0x000088ff),
 8:('native AuxKC returned no auxiliary KC',0x0000ff88),
 9:('physical metadata and ROUND_TWIG complete',0x008800ff),
 10:('pre-pmap high address guard passed',0x00ffffff),
}
EXPECTED_ORDER=[
 'set_mmu_ttb_alternate','thor_entry10_post_ttbr1',
 'thor_vm_pre_ttbr0_retire_probe','thor_vm_ttbr0_ready_gate',
 'thor_vm_hw07_fb_prepare','set_mmu_ttb',
 'thor_vm_grid_stage', # 4
 'thor_vm_grid_stage', # 5
 'thor_vm_hw09_post_rebind_gate',
 'thor_vm_grid_stage', # 7
 'arm_vm_auxkc_init',
 'thor_vm_grid_stage', # 8
 'thor_vm_grid_stage', # 9
 'thor_vm_hw09_pre_pmap_gate'
]

def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b)
    return h.hexdigest()

def verify_source(vm,init):
    if vm.count('thor_vm_grid_stage(0U, 0x0000ff00U)')!=1 or (
        vm.count('thor_vm_grid_stage(3U, 0x008080ffU)')!=1):
        raise ValueError('4x4 baseline stages not initialized')
    if vm.count('thor_vm_grid_stage(2U, 0x00ff638aU)')!=1 or (
        vm.count('thor_vm_grid_stage(10U, 0x00ffffffU)')!=1):
        raise ValueError('stage02 coral and stage10 white must have different verified colors')
    if len({color for name,color in STAGE_COLORS.values()})!=len(STAGE_COLORS):
        raise ValueError('all 11 executed checkpoints must have unique colors')
    for name,value in SOURCE_CONSTANTS.items():
        expect='#define '+name+' '+value
        if vm.count(expect)!=1:
            raise ValueError('HW10 grid geometry source mismatch '+name)
    if 'THOR_GRID_ALIAS (LOW_GLOBAL_BASE_ADDRESS + (0ULL << 12))' not in vm:
        raise ValueError('high grid VA alias not fixed to reserved zero L3')
    if 'gThorGridMask != ((1U << slot) - 1U)' not in vm:
        raise ValueError('consecutive stage bitmask gate missing')
    if 'thor_vm_grid_init(); /* 4x4 x42px rows' not in vm:
        raise ValueError('HW10 grid init missing')
    if vm.count('THOR_GRID_L3_START + i] =')!=1:
        raise ValueError('one and only one grid leaf PTE installation')
    if 'THOR_GRID_FB_END > 0xb8000000ULL + (1440ULL * 3200ULL * 4ULL)' not in vm:
        raise ValueError('GOP physical aperture upper bound missing')
    if 'THOR_GRID_L3_START + THOR_GRID_FB_PAGES > 384U' not in vm:
        raise ValueError('315 mapped L3 entries not constrained below 384')
    if 'y + THOR_GRID_TILE_HEIGHT > 224U' not in vm:
        raise ValueError('larger graphics tile lacks runtime strict y bounds')
    if vm.count('THOR_GRID_ALIAS + i * ARM_PGBYTES')!=1:
        raise ValueError('new grid high VA leaf probes missing')
    if 'THOR_HW07_L3_START + i] =' not in vm:
        raise ValueError('retained old 20-page alias missing')
    if 'l3[i] != 0' not in vm:
        raise ValueError('zero table check removed')
    if 'thor_vm_grid_stage(6U, 0x00ff8000U)' not in vm:
        raise ValueError('post-pointer guard orange stage missing')
    if 'thor_vm_grid_stage(10U, 0x00ffffffU)' not in vm:
        raise ValueError('pre-pmap white stage missing')
    for idx,rgb in ((4,0x00ff00ff),(5,0x00ffff00),(7,0x000088ff),
                    (8,0x0000ff88),(9,0x008800ff)):
        expect='thor_vm_grid_stage('+str(idx)+'U, 0x'+format(rgb,'08x')+'U)'
        if init.count(expect)!=1:
            raise ValueError('missing native checkpoint '+expect)
    if 'thor_hw09_pre_pmap_marker();' in vm:
        raise ValueError('overlapping HW09 blue marker still active')
    if 'thor_hw08_post_retire_marker();' in vm:
        raise ValueError('overlapping HW08 yellow marker still active')
    if 'thor_vm_hw07_high_marker(); /* visible MAGENTA' in init:
        raise ValueError('legacy magenta stripe still called')
    if 'thor_vm_grid_stage(9U' not in init:
        raise ValueError('metadata boundary missing')
    if 'thor_vm_hw09_pre_pmap_gate(args, dynamic_memory_begin)' not in init:
        raise ValueError('stage10 is not after rounded metadata')
    if not re.search(r'if \(arm_vm_auxkc_init\(\)\)',init):
        raise ValueError('native AuxKC was removed')
    if 'thor_vm_grid_stage(8U' not in init:
        raise ValueError('real AuxKC returned checkpoint missing')
    if 'pmap_bootstrap(dynamic_memory_begin)' not in init:
        raise ValueError('original native pmap source unexpectedly deleted')
    return {'grid_source_semantics':True,'full_16_slot_baseline':True,
      'sequential_bitmask_gate':True,'native_stage_4_to_9':True,
      'final_guard_stage_10':True}

def tile_geometry():
    page=4096; phys=0xb805a000
    va=0xfffffff000000000
    page_count=315
    height=224;width=1440
    assert phys + page_count*page==0xb8195000
    assert page_count*page==height*width*4
    assert 0+page_count<=384 and 480+20<=512
    assert va>>48==0xffff
    rectangles=[]
    allpixels=set()
    for slot in range(16):
        row,col=divmod(slot,4)
        x=16+352*col
        y=8+54*row
        assert x+328<=1440 and y+42<=224
        coords=(x,y,328,42)
        for py in range(y,y+42):
            for px in range(x,x+328):
                spot=py*1440+px
                if spot in allpixels:
                    raise ValueError('grid cells overlap')
                allpixels.add(spot)
                assert spot*4+3 < page_count*page
        rectangles.append({'slot':slot,'row':row,'column':col,
           'relative_xywh':coords,
           'physical_first_pixel':hex(phys+(y*1440+x)*4),
           'virtual_first_pixel':hex(va+(y*1440+x)*4),
           'color_hex':'#%06X'%STAGE_COLORS[slot][1] if slot in STAGE_COLORS else '#202020',
           'checkpoint':STAGE_COLORS[slot][0] if slot in STAGE_COLORS else 'reserved/inactive'})
    assert len(rectangles)==16 and len(allpixels)==16*328*42
    return {'columns':4,'rows':4,'cells':rectangles,
       'tile_width_pixels':328,'tile_height_pixels':42,
       'gutter_horizontal_pixels':24,'gutter_vertical_pixels':12,
       'fb_existing_owned_pages':page_count,
       'fb_existing_owned_window_physical':[hex(phys),hex(phys+page_count*page)],
       'new_high_alias_L3_indices':[0,314],
       'old_hw07_alias_L3_indices':[480,499],
       'overlap_with_old_alias_indices':False,
       'new_page_table_allocations':0,
       'all_grid_tiles_in_bounds':True}

def find_all(rows,name):
    return [i for i,(_,ins) in enumerate(rows) if old.invoke(ins,name)]
def one(rows,name):
    hits=find_all(rows,name)
    if len(hits)!=1:
        raise ValueError(name+' expected one call, got '+str(hits))
    return hits[0]

def preceding_slot(rows,i,slot):
    # Compiler emits mov w0,#constant near every real call, not just C literals.
    prior=[ins for _,ins in rows[max(0,i-7):i]]
    return any(re.search(r'\bmov\s+w0,\s*#0x'+format(slot,'x')+r'\b',ins) for ins in prior)

def verify_armvm(rows):
    order=[
      ('set_mmu_ttb_alternate',one(rows,'set_mmu_ttb_alternate')),
      ('thor_entry10_post_ttbr1',one(rows,'thor_entry10_post_ttbr1')),
      ('thor_vm_pre_ttbr0_retire_probe',one(rows,'thor_vm_pre_ttbr0_retire_probe')),
      ('thor_vm_ttbr0_ready_gate',one(rows,'thor_vm_ttbr0_ready_gate')),
      ('thor_vm_hw07_fb_prepare',one(rows,'thor_vm_hw07_fb_prepare')),
      ('set_mmu_ttb',one(rows,'set_mmu_ttb'))]
    stages=find_all(rows,'thor_vm_grid_stage')
    if len(stages)!=5:
        raise ValueError('expected 5 real direct grid stage calls in arm_vm_init, got '+str(stages))
    for i,slot in zip(stages,(4,5,7,8,9)):
        if not preceding_slot(rows,i,slot):
            raise ValueError('wrong stage id '+str(slot)+' at linked instruction '+str(i))
    order += [('stage4',stages[0]),('stage5',stages[1]),
       ('post_rebind_guard',one(rows,'thor_vm_hw09_post_rebind_gate')),
       ('stage7',stages[2]),('native_AuxKC',one(rows,'arm_vm_auxkc_init')),
       ('stage8',stages[3]),('stage9',stages[4]),
       ('pre_pmap_guard',one(rows,'thor_vm_hw09_pre_pmap_gate'))]
    if [i for _,i in order]!=sorted(i for _,i in order):
        raise ValueError('native five-stage execution order violated')
    if find_all(rows,'pmap_bootstrap'):
        raise ValueError('pmap_bootstrap was called in HW10 candidate')
    if find_all(rows,'thor_vm_hw07_high_marker'):
        raise ValueError('legacy overlapping magenta still active in arm_vm_init')
    critical=[ins for _,ins in rows[order[5][1]:stages[0]+1]]
    if len(critical)<5 or not (old.invoke(critical[0],'set_mmu_ttb') and
            'tlbi' in critical[1] and 'vmalle1is' in critical[1] and
            'dsb' in critical[2] and 'ish' in critical[2] and
            'isb' in critical[3]):
        raise ValueError('native TTBR0, TLBI/DSB/ISB not immediately before cell4')
    rebinding=[ins for _,ins in rows[stages[0]+1:stages[1]]]
    if sum(old.invoke(ins,'phystokv') for ins in rebinding)!=2:
        raise ValueError('two real pointer rebindings not between cell4 and cell5')
    if not any(re.search(r'\bstr\s+w\d+,\s*\[x\d+',ins) for ins in rebinding):
        raise ValueError('kva_active store absent between stage4 and stage5')
    if sum(bool(re.search(r'\bstr\s+x0,\s*\[x\d+',ins)) for ins in rebinding)!=2:
        raise ValueError('two global high pointers not updated between stages4 and5')
    # For direct pre-AuxKC guard, bad AuxKC causes reset, never blue.
    region=[ins for _,ins in rows[order[8][1]+1:stages[2]]]
    if not any(old.invoke(ins,'thor_entry09_reset') for ins in region):
        raise ValueError('unsafe AuxKC case not reset before cell7')
    if not any(re.search(r'\bcbz\s+x\d+,\s*0x',ins) for ins in region):
        raise ValueError('null AuxKC branch missing before cell7')
    nxt=rows[one(rows,'arm_vm_auxkc_init')+1][1]
    if not re.search(r'\bcbz\s+w0,\s*0x',nxt):
        raise ValueError('HW10 true/false auxKC split missing after call')
    return {'call_order':order,'real_direct_stage_slots':[4,5,7,8,9],
        'native_TTBR0_and_TLBI':True,'pointer_rebind_after_stage4_before_stage5':True,
        'native_auxkc_call_between_stage7_and_stage8':True,
        'no_pmap_call_before_bounded_stop':True}

def verify_grid_helpers(ins):
    prep=ins['_thor_vm_hw07_fb_prepare']
    init=ins['_thor_vm_grid_init']
    paint=ins['_thor_vm_grid_paint']
    stage=ins['_thor_vm_grid_stage']
    guard=ins['_thor_vm_hw09_post_rebind_gate']
    pregate=ins['_thor_vm_hw09_pre_pmap_gate']
    if not any('#0x13b' in a for _,a in prep):
        raise ValueError('315-page PTE handling absent from real linked prepare')
    if not any('tlbi' in a and 'vmalle1is' in a for _,a in prep):
        raise ValueError('high alias install lacks real TLBI')
    if not any('b\t_thor_vm_grid_init' in a for _,a in prep):
        raise ValueError('high alias prepare did not call grid initialization')
    if len(find_all(init,'thor_vm_grid_paint'))!=16:
        raise ValueError('16 separate gray tiles not emitted in real grid_init')
    if len(find_all(init,'thor_vm_grid_stage'))!=3 or not any(
       'b\t_thor_vm_grid_stage' in a for _,a in init):
        raise ValueError('4 baseline checkpoint calls/last tail not generated')
    if not any('dc' in a and 'cvac' in a for _,a in init):
        raise ValueError('initial clear cache flush missing')
    if not any('dc' in a and 'cvac' in a for _,a in paint):
        raise ValueError('tile-level cache clean missing')
    if not any(re.search(r'\bstr\s+w\d+',a) for _,a in paint):
        raise ValueError('tile color pixel store missing')
    if not any('dsb' in a and 'sy' in a for _,a in paint):
        raise ValueError('pixel write+clean barrier missing')
    if one(stage,'thor_vm_grid_paint') <= 0:
        raise ValueError('sequential bitmask does not actually invoke painter')
    if not any(old.invoke(a,'thor_entry09_reset') for _,a in stage):
        raise ValueError('wrong sequence does not cause PSCI reset')
    if not any(re.search(r'\blsl\s+w\d+,\s*w\d+,\s*w0',a) for _,a in stage):
        raise ValueError('stage sequence bitmask shift not in real linked code')
    if not any(re.search(r'\bcmp\s+w\d+,\s*w\d+',a) for _,a in stage):
        raise ValueError('stage mask compare missing')
    if not any(re.search(r'\borr\s+w\d+,\s*w\d+,\s*w\d+',a) for _,a in stage):
        raise ValueError('stage completion bit not recorded')
    # Stage6 is only in successful branch of the post-rebind gate.
    if not any('b\t_thor_vm_grid_stage' in a for _,a in guard):
        raise ValueError('orange checkpoint not guarded after 8 probes')
    if sum(old.invoke(a,'thor_vm_s1e1r_ok') for _,a in guard)!=8:
        raise ValueError('post rebind guard lost eight real EL1 translations')
    if sum(old.invoke(a,'thor_hw07_writable_pa') for _,a in guard)!=2:
        raise ValueError('post rebind guard lost 2 real writable alias probes')
    if not any(old.invoke(a,'thor_entry09_reset') for _,a in guard):
        raise ValueError('post-rebind failure not fail closed')
    if any(old.invoke(a,'thor_hw08_post_retire_marker') for _,a in guard):
        raise ValueError('old overlapping yellow band may overwrite grid')
    # Stage10 is only in the successful branch after 7 EL1 checks
    # and 4 extra PA tests (2 legacy and 2 full-grid endpoints).
    if len(find_all(pregate,'thor_vm_s1e1r_ok'))!=7:
        raise ValueError('pre-pmap translation guard unexpectedly changed')
    if len(find_all(pregate,'thor_hw07_writable_pa'))!=4:
        raise ValueError('pre-pmap full-grid endpoints not independently checked')
    if len(find_all(pregate,'thor_vm_grid_stage'))!=1:
        raise ValueError('one final white success grid stage required')
    if not preceding_slot(pregate,one(pregate,'thor_vm_grid_stage'),10):
        raise ValueError('final pre-pmap stage id is not 10')
    if any(old.invoke(a,'pmap_bootstrap') for _,a in pregate):
        raise ValueError('HW10 gate executed unvalidated pmap')
    return {'grid_315_page_install_with_TLBI':True,
       'init_16_dark_cells_4_baselines':True,
       'per_cell_real_pixel_store_and_CVAC':True,
       'mask_monotonic_enforced_in_linked_machinecode':True,
       'stage6_guard_after_8_EL1_checks_2_writable_probes':True,
       'stage10_after_7_EL1_checks_4_PA_probes':True,
       'no_overlap_with_previous_HW09_marker':True}

def verify_final_gate_cfg(rows):
    edges=old.successors(rows)
    seen=set()
    q=deque([(0,0,0,False)])
    successes=set()
    stops=0
    while q:
        i,nread,nw,marked=q.popleft()
        state=(i,nread,nw,marked)
        if state in seen:continue
        seen.add(state)
        if len(seen)>25000:
            raise ValueError('pre-pmap CFG state count exploded')
        a,asm=rows[i]
        if old.invoke(asm,'thor_vm_s1e1r_ok'): nread+=1
        if old.invoke(asm,'thor_hw07_writable_pa'): nw+=1
        if nread>7 or nw>4:
            raise ValueError('unexpected number of real pre-pmap translations')
        if old.invoke(asm,'thor_vm_grid_stage'):
            if (nread,nw,marked)!=(7,4,False):
                raise ValueError('white success reachable before full grid and VM guards')
            marked=True
            successes.add((nread,nw))
        forbidden=('thor_entry09_mark','thor_entry09_stop','thor_entry09_fail',
                   'set_mmu_ttb','pmap_bootstrap','thor_hw09_pre_pmap_marker')
        if any(old.invoke(asm,name) for name in forbidden):
            raise ValueError('unsafe low-VA/pmap code reachable from pre-pmap gate')
        if old.invoke(asm,'thor_entry09_reset'):
            stops+=1;continue
        if asm.split()[0]=='ret':
            raise ValueError('pre-pmap gate returned into unsafe native code')
        for nxt in edges[i]:
            q.append((nxt,nread,nw,marked))
    if successes!={(7,4)} or not stops:
        raise ValueError('successful 7/4 guarded white checkpoint missing')
    return {'linked_cfg_states':len(seen),
       'white_only_after_7_EL1_4_PA_checks':True,
       'abort_paths':stops,'never_returns_to_unvalidated_pmap':True}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--kernel',required=True,type=Path)
    ap.add_argument('--out',required=True,type=Path)
    args=ap.parse_args()
    kernel=args.kernel.resolve()
    dest=args.out.resolve()
    if not kernel.is_file() or dest.exists():
        raise ValueError('kernel must exist; immutable report must not')
    vm=(ROOT/'.cache/xnu-work/osfmk/arm64/thor_entry09_vm.inc.c').read_text()
    arm=(ROOT/'.cache/xnu-work/osfmk/arm64/arm_vm_init.c').read_text()
    source=verify_source(vm,arm)
    geom=tile_geometry()
    names=['_arm_vm_init','_thor_vm_hw07_fb_prepare',
           '_thor_vm_grid_init','_thor_vm_grid_paint','_thor_vm_grid_stage',
           '_thor_vm_hw09_post_rebind_gate','_thor_vm_hw09_pre_pmap_gate',
           '_arm_vm_auxkc_init']
    ins={name:old.disasm(kernel,name) for name in names}
    armproof=verify_armvm(ins['_arm_vm_init'])
    gridproof=verify_grid_helpers(ins)
    auxproof=hw09.check_auxkc(ins['_arm_vm_auxkc_init'])
    final=verify_final_gate_cfg(ins['_thor_vm_hw09_pre_pmap_gate'])
    # Mutation checks: each unsafe skip must cause a FAIL.
    def rejected(func,*params):
        try:func(*params)
        except (ValueError,RuntimeError):
            return True
        raise ValueError('unsafe mutation was not rejected')
    def change(rows,pat,repl):
        return [(a,re.sub(pat,repl,s)) for a,s in rows]
    mutated={
      'skip_TTBR0_TLBI':rejected(verify_armvm,change(ins['_arm_vm_init'],r'\btlbi\s+vmalle1is\b','nop')),
      'skip_native_AuxKC':rejected(verify_armvm,change(ins['_arm_vm_init'],r'_arm_vm_auxkc_init\b','_bypassed_auxkc')),
      'change_stage7_id':rejected(verify_armvm,change(ins['_arm_vm_init'],r'\bmov\s+w0,\s*#0x7\b','mov w0, #0x6')),
      'unsafe_stage10_low_FB':rejected(verify_final_gate_cfg,change(ins['_thor_vm_hw09_pre_pmap_gate'],r'_thor_vm_grid_stage\b','_thor_entry09_mark')),
      'wrong_FB_physical_window':rejected(verify_source,vm.replace('#define THOR_GRID_FB_START 0xb805a000ULL','#define THOR_GRID_FB_START 0xb805b000ULL'),arm),
      'nonmonotonic_stage_mask':rejected(verify_source,vm.replace('gThorGridMask != ((1U << slot) - 1U)','gThorGridMask != 0U'),arm),
      'unsafe_tile_height':rejected(verify_source,vm.replace('#define THOR_GRID_TILE_HEIGHT 42U','#define THOR_GRID_TILE_HEIGHT 44U'),arm),
      'unsafe_new_PA_extent':rejected(verify_source,vm.replace('#define THOR_GRID_FB_END 0xb8195000ULL','#define THOR_GRID_FB_END 0xb81a5000ULL'),arm),
      'unsafe_L3_index':rejected(verify_source,vm.replace('#define THOR_GRID_L3_START 0U','#define THOR_GRID_L3_START 384U'),arm),
      'duplicate_white_slot02':rejected(verify_source,vm.replace('thor_vm_grid_stage(2U, 0x00ff638aU)',
          'thor_vm_grid_stage(2U, 0x00ffffffU)'),arm)
    }
    proof={'schema':'thor-hw12-unique-colors-4x4-grid-v1',
      'created_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'result':'PASS_COMPILED_HW12_UNIQUE_11_COLORS_WITH_CORAL_SLOT02_WHITE_SLOT10',
      'kernel_sha256':sha(kernel),
      'source_checks':source,'tile_geometry':geom,
      'linked_native_arm_vm':armproof,'linked_grid_helpers':gridproof,
      'native_auxkc':auxproof,'linked_pre_pmap_CFG':final,
      'fault_injection_rejected':mutated,
      'hardware_tested':False,'device_actions':0,
      'pmap_bootstrap_executed':False,'arm_vm_init_returned':False,
      'single_use_required':True}
    dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open('x') as f:json.dump(proof,f,indent=2);f.write('\n')
    print(json.dumps({'result':proof['result'],'kernel_sha256':proof['kernel_sha256'],
       'grid_cells':len(geom['cells']),
       'native_stages':armproof['real_direct_stage_slots'],
       'pre_pmap_CFG_states':final['linked_cfg_states'],
       'mutations_rejected':len(mutated),'phone_actions':0},indent=2))
if __name__=='__main__':main()
