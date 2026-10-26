#!/usr/bin/env python3
"""Prove the native pmap lock-group registration cannot grow its static slab."""
from pathlib import Path
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work';B=R/'.cache/mem04-baseline';name='osfmk/kern/lock_group.c'
p=B/name;assert not p.exists();p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((S/name).read_bytes())
p=S/name;s=p.read_text();s+='''
#if defined(XNU_THOR_EARLY_C) && XNU_THOR_EARLY_C
/* MEM04 read-only admission check: the next native pmap group must fit the
 * already initialized static compact-ID slab. Never allocate/lock here. */
extern uint32_t thor_mem04_lock_group_budget(uint32_t reserve);
uint32_t __attribute__((noinline))
thor_mem04_lock_group_budget(uint32_t reserve)
{
	extern void thor_entry09_reset(void) __attribute__((noreturn));
	_Static_assert(COMPACT_ID_COUNT_BASE==1024, "MEM04 static lock-group slab");
	_Static_assert(LCK_GRP_ATTR_ID_MASK>=1023, "MEM04 compact group ID range");
	if(startup_phase!=STARTUP_SUB_LOCKS || reserve>1U ||
	    lck_grp_table.cidt_array[0]!=lck_grp_table_array0 ||
	    lck_grp_table.cidt_bitmap[0]!=lck_grp_table_bits0 ||
	    lck_grp_table.cidt_allocator!=NULL || lck_grp_table.cidt_waiters ||
	    lck_grp_table.cidt_count>1024U)thor_entry09_reset();
	if(reserve) {
		if(lck_grp_table.cidt_first_free>=1024U || lck_grp_table.cidt_count>=1024U)
			thor_entry09_reset();
		bool found=false;
		for(unsigned i=0;i<BITMAP_LEN(1024);i++) {
			uint64_t bits=lck_grp_table_bits0[i];
			if(bits) {
				unsigned bit=(unsigned)__builtin_ctzll(bits);
				if(lck_grp_table_array0[i*64U+bit]!=NULL)thor_entry09_reset();
				found=true;break;
			}
		}
		if(!found)thor_entry09_reset();
	}
	return lck_grp_table.cidt_count;
}
#endif
''';p.write_text(s)
p=S/'osfmk/arm64/thor_entry09_vm.inc.c';s=p.read_text();s=s.replace('static volatile uint32_t gThorMem04PmapWrites;','static volatile uint32_t gThorMem04PmapWrites;\nstatic volatile uint32_t gThorMem04LockGroups;\nextern uint32_t thor_mem04_lock_group_budget(uint32_t reserve);')
s=s.replace('    gThorMem04PmapStart=first;','    gThorMem04LockGroups=thor_mem04_lock_group_budget(1U);\n    gThorMem04PmapStart=first;')
s=s.replace('    thor_mem04_pmap_native_check(gThorMem04PmapStart,next);','    if(thor_mem04_lock_group_budget(0U)!=gThorMem04LockGroups+1U)thor_entry09_reset();\n    thor_mem04_pmap_native_check(gThorMem04PmapStart,next);')
p.write_text(s)
