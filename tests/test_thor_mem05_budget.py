#!/usr/bin/env python3
"""Exercise the exact production C planner against independent native-loop simulation."""
import ctypes
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HEADER = ROOT / 'scripts/thor_mem05_vm_contract.h'
if not HEADER.exists():
    HEADER = pathlib.Path(__file__).with_name('thor_mem05_vm_contract.h')
TWIG = 2 << 20
MAXIMUM = 0xfffffffbffffffff

class Plan(ctypes.Structure):
    _fields_ = [('heap_start',ctypes.c_uint64),('heap_end',ctypes.c_uint64),
        ('window_start',ctypes.c_uint64),('window_end',ctypes.c_uint64),
        ('heap_pages',ctypes.c_uint32),('window_pages',ctypes.c_uint32),
        ('total_pages',ctypes.c_uint32)]

class BudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='thor-mem05-budget-')
        d = pathlib.Path(cls.temp.name)
        native=HEADER.with_name('thor_mem05_vm.inc.c').read_text()
        begin=native.index('thor_mem05_ptd_guard(')
        opening=native.index('{',begin)
        depth=1;closing=opening+1
        while depth:
            if native[closing]=='{':depth+=1
            if native[closing]=='}':depth-=1
            closing+=1
        actual_guard='void '+native[begin:closing]
        source = '#include <stdint.h>\n#include <setjmp.h>\n' + HEADER.read_text() + '''
int plan(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,struct thor_mem05_plan *p)
{ return thor_mem05_make_plan(a,b,c,d,e,p); }
int allocation(const struct thor_mem05_plan *p,uint64_t a,uint64_t b,uint64_t c,uint32_t d)
{ return thor_mem05_allocation_allowed(p,a,b,c,d); }
static struct thor_mem05_plan gThorMem05Plan;
static uint32_t gThorMem05Active,gThorMem05Allocated,gThorMem05Registered;
static uint64_t gThorMem04PmapStart=0xf9000000ULL;
#define ARM_PGBYTES 4096ULL
static uint64_t phystokv(uint64_t pa) { return pa; }
static jmp_buf reset_target;
static void thor_entry09_reset(void) __attribute__((noreturn));
static void thor_entry09_reset(void) { longjmp(reset_target,1); }
''' + actual_guard + '''
int ptd_guard(uint32_t active,uint32_t allocated,uint32_t registered,uint32_t total,
              uint32_t remaining,uint64_t head)
{
    gThorMem05Active=active;gThorMem05Allocated=allocated;
    gThorMem05Registered=registered;gThorMem05Plan.total_pages=total;
    if(setjmp(reset_target)) return 0;
    thor_mem05_ptd_guard(remaining,head);return 1;
}
'''
        (d/'harness.c').write_text(source)
        compiler = shutil.which('cc')
        assert compiler
        output = d/('contract.dylib' if sys.platform == 'darwin' else 'contract.so')
        subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror',
            '-dynamiclib' if sys.platform == 'darwin' else '-shared',
            '-fPIC',str(d/'harness.c'),'-o',str(output)],check=True,capture_output=True)
        cls.lib = ctypes.CDLL(str(output))
        cls.lib.plan.argtypes = [ctypes.c_uint64]*5+[ctypes.POINTER(Plan)]
        cls.lib.plan.restype = ctypes.c_int
        cls.lib.allocation.argtypes = [ctypes.POINTER(Plan)]+[ctypes.c_uint64]*3+[ctypes.c_uint32]
        cls.lib.allocation.restype = ctypes.c_int
        cls.lib.ptd_guard.argtypes=[ctypes.c_uint32]*5+[ctypes.c_uint64]
        cls.lib.ptd_guard.restype=ctypes.c_int
    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()
    def make(self,start=0xfffffff040000000,memory=64<<20,video=1440*3200*4,debug=4096,maximum=MAXIMUM):
        p=Plan()
        return self.lib.plan(start,memory,video,debug,maximum,ctypes.byref(p)),p
    def test_actual_C_against_native_loop_simulation(self):
        randomizer=random.Random(0x54484f52)
        for _ in range(4096):
            start=0xfffffff020000000+randomizer.randrange(16384)*TWIG
            debug=randomizer.randrange(1,513)*4096
            ok,p=self.make(start=start,debug=debug)
            self.assertEqual(ok,1)
            end=start+(12<<20)+1440*3200*4
            while end%(8<<20):
                end+=4096
            va=start; heap=[]
            while va<end:
                heap.append(va); va+=TWIG
            va=(MAXIMUM&~(TWIG-1))-debug; window=[]
            while va<MAXIMUM:
                window.append(va); va+=TWIG
            self.assertEqual(p.heap_end,end)
            self.assertEqual(p.heap_pages,len(heap))
            self.assertEqual(p.window_pages,len(window))
            self.assertEqual(p.total_pages,len(heap)+len(window))
            self.assertLessEqual(p.total_pages,20)
    def test_memory_ownership_size_cannot_expand(self):
        for size in [0,(64<<20)-1,(64<<20)+1,128<<20,256<<20,(1<<64)-1]:
            self.assertEqual(self.make(memory=size)[0],0)
    def test_different_video_and_geometry_rejected(self):
        for video in [0,1440*3200*4-1,1440*3200*4+4096,1080*1920*4]:
            self.assertEqual(self.make(video=video)[0],0)
    def test_debug_extent_and_alignment_rejected(self):
        for debug in [0,1,4095,4097,TWIG+4096,(1<<64)-1]:
            self.assertEqual(self.make(debug=debug)[0],0)
    def test_noncanonical_misaligned_wrapping_and_alias_extents_rejected(self):
        for start in [0,0xfffffff040000001,(1<<64)-TWIG,0xfffffff000000000,
                      0xfffffff000000000-TWIG,MAXIMUM&~(TWIG-1)]:
            self.assertEqual(self.make(start=start)[0],0)
    def test_kernel_top_cannot_change(self):
        for maximum in [0,MAXIMUM-1,(1<<64)-1]:
            self.assertEqual(self.make(maximum=maximum)[0],0)
    def test_each_allocation_and_exact_exhaustion(self):
        _,p=self.make(); first=0xf9600000; limit=first+p.total_pages*4096
        for count in range(p.total_pages):
            self.assertEqual(self.lib.allocation(ctypes.byref(p),first,limit,first+count*4096,count),1)
        self.assertEqual(self.lib.allocation(ctypes.byref(p),first,limit,limit,p.total_pages),0)
    def test_short_pool_wrapped_cursor_and_wrong_cursor_rejected(self):
        _,p=self.make(); first=0xf9600000
        for limit,cursor,count in [(first-1,first,0),(first+p.total_pages*4096-1,first,0),
            (first+0x100000,first+1,0),(first+0x100000,first,1),
            (first+0x100000,first,p.total_pages)]:
            self.assertEqual(self.lib.allocation(ctypes.byref(p),first,limit,cursor,count),0)
    def test_unaligned_first_page_rejected(self):
        _,p=self.make()
        self.assertEqual(self.lib.allocation(ctypes.byref(p),0xf9600001,0xfa000000,0xf9600001,0),0)
    def test_exact_production_PTD_guard_accepts_all_valid_pool_slots(self):
        first=0xf9000000+40*4096
        for registered in range(20):
            for page in range(2):
                for index in range(51):
                    self.assertEqual(self.lib.ptd_guard(1,registered+1,registered,20,
                        102-registered,first+page*4096+index*64),1)
    def test_production_PTD_guard_rejects_growth_and_wrong_phase(self):
        head=0xf9000000+41*4096
        for state in [(0,1,0,20,102),(2,1,0,20,102),(1,0,0,20,102),
            (1,2,0,20,102),(1,1,0,20,0),(1,1,0,20,101),
            (1,21,20,20,82),(1,1,0,0,102)]:
            self.assertEqual(self.lib.ptd_guard(*state,head),0)
    def test_production_PTD_guard_rejects_metadata_alias_misalignment_and_overrun(self):
        first=0xf9000000+40*4096
        for head in [0,first-64,first+1,first+51*64,first+4096+51*64,first+8192]:
            self.assertEqual(self.lib.ptd_guard(1,1,0,20,102,head),0)

if __name__=='__main__': unittest.main()
