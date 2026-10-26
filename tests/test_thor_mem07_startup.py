#!/usr/bin/env python3
"""Execute production MEM07 startup/serial/kprintf guards with faulted inputs."""
from pathlib import Path
import hashlib,json,os,re,subprocess,tempfile,unittest
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work'
def function(text,name):
    m=re.search(r'\n'+name+r'\([^;{]*\)\s*\{',text);assert m,name
    at=m.end();depth=1
    while depth:depth+=(text[at]=='{')-(text[at]=='}');at+=1
    return 'void __attribute__((noinline))'+text[m.start():at]
class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup);p=Path(cls.tmp.name)
        files=['osfmk/kern/startup.c','pexpert/arm/pe_serial.c','pexpert/arm/pe_kprintf.c']
        funcs=['thor_mem07_startup_state','thor_mem07_serial_state','thor_mem07_kprintf_state']
        production='\n'.join(function((S/f).read_text(),n) for f,n in zip(files,funcs))
        code='''#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "thor_mem07_contract.h"
#define STARTUP_DEBUG_NONE 0U
#define STARTUP_SUB_LOCKS 3U
#define STARTUP_SUB_KPRINTF 4U
#define STARTUP_RANK_FIRST 0U
#define TRUE 1
struct startup_entry {uint32_t subsystem,rank;void(*func)(const void*);const void*arg;};
static struct startup_entry startup_entries[4],*startup_entries_end=startup_entries+4,*startup_entry_cur;
static unsigned startup_debug,startup_phase;
static void good(const void*p){(void)p;} static void bad(const void*p){(void)p;}
static void(*thor_mem07_kprintf_callback(void))(const void*){return good;}
static unsigned soc,progress;static bool uart_initted;
static void *gPESF;static uintptr_t pe_arm_get_soc_base_phys(void){return soc;}
static bool boot_progress_active(void){return progress;}
static struct {unsigned initialized;}PE_state;
static void console_write_unbuffered(char c){(void)c;}
static void other_output(char c){(void)c;}
static void(*PE_kputc)(char);
static bool disable_serial_output=true,disable_kprintf_output=true;
void __attribute__((noreturn)) thor_entry09_reset(void){exit(97);}
'''+production+'''
int main(int argc,char **argv){assert(argc==2);const char*m=argv[1];
 startup_entries[0]=(struct startup_entry){3,0,good,0};
 startup_entries[1]=(struct startup_entry){4,0,good,0};
 startup_entries[2]=(struct startup_entry){5,0,bad,0};
 startup_entries[3]=(struct startup_entry){6,0,bad,0};
 startup_entry_cur=startup_entries+1;startup_phase=3;PE_state.initialized=1;
 if(!strcmp(m,"before")){thor_mem07_startup_state(0);return 0;}
 if(!strcmp(m,"after")){startup_entry_cur++;startup_phase=4;thor_mem07_startup_state(1);return 0;}
 if(!strcmp(m,"phasepolicy")){
  for(unsigned phase=0;phase<=4;phase++){
   unsigned mask=phase==4?0xffff:0x7fff;
   assert(thor_mem07_phase_policy(phase,phase,4096,4096,0,mask));
   for(unsigned bit=0;bit<64;bit++)assert(!thor_mem07_phase_policy(phase,phase,4096,4096,1ULL<<bit,mask));
   assert(!thor_mem07_phase_policy(phase+1,phase,4096,4096,0,mask));
   assert(!thor_mem07_phase_policy(phase,phase,8192,4096,0,mask));
   assert(!thor_mem07_phase_policy(phase,phase,4096,4096,0,mask^1));
  }return 0;
 }
 if(!strncmp(m,"startup-",8)){
  if(!strcmp(m,"startup-rank"))startup_entries[1].rank=1;
  if(!strcmp(m,"startup-func"))startup_entries[1].func=bad;
  if(!strcmp(m,"startup-arg"))startup_entries[1].arg=(void*)1;
  if(!strcmp(m,"startup-extra"))startup_entries[2].subsystem=4;
  if(!strcmp(m,"startup-missing"))startup_entry_cur=startup_entries_end;
  if(!strcmp(m,"startup-phase"))startup_phase=4;
  if(!strcmp(m,"startup-debug"))startup_debug=1;
  if(!strcmp(m,"startup-subsystem"))startup_entries[1].subsystem=5;
  thor_mem07_startup_state(0);return 98;
 }
 if(!strncmp(m,"serial-",7)){
  uart_initted=!strcmp(m,"serial-after");
  if(!strcmp(m,"serial-before")){thor_mem07_serial_state(0);return 0;}
  if(!strcmp(m,"serial-after")){thor_mem07_serial_state(1);return 0;}
  if(!strcmp(m,"serial-device"))gPESF=(void*)1;
  if(!strcmp(m,"serial-soc"))soc=0x3f000000;
  if(!strcmp(m,"serial-wrongphase"))uart_initted=true;
  thor_mem07_serial_state(0);return 98;
 }
 if(!strncmp(m,"kprintf-",8)){
  if(!strcmp(m,"kprintf-before")){thor_mem07_kprintf_state(0);return 0;}
  PE_kputc=console_write_unbuffered;
  if(!strcmp(m,"kprintf-after")){thor_mem07_kprintf_state(1);return 0;}
  if(!strcmp(m,"kprintf-callback"))PE_kputc=other_output;
  if(!strcmp(m,"kprintf-serial"))disable_serial_output=false;
  if(!strcmp(m,"kprintf-enabled"))disable_kprintf_output=false;
  if(!strcmp(m,"kprintf-progress"))progress=1;
  if(!strcmp(m,"kprintf-platform"))PE_state.initialized=0;
  thor_mem07_kprintf_state(1);return 98;
 }return 99;
}
'''
        (p/'startup.c').write_text(code);cls.exe=p/'startup'
        subprocess.run(['xcrun','clang','-std=c11','-O2','-I',str(R/'scripts'),str(p/'startup.c'),'-o',str(cls.exe)],capture_output=True,text=True,check=True)
        cls.proof={'schema':'thor-mem07-production-C-startup-guards-v1','result':'PASS_NATIVE_READONLY_GUARDS_WITH_FAULTS',
            'production_functions_sha256':hashlib.sha256(production.encode()).hexdigest(),
            'host_harness_sha256':hashlib.sha256(code.encode()).hexdigest(),
            'source_sha256':{f:hashlib.sha256((S/f).read_bytes()).hexdigest() for f in files},'phone_actions':0}
        out=os.environ.get('THOR_MEM07_STARTUP_AUDIT')
        if out:
            dest=Path(out);assert not dest.exists();dest.write_text(json.dumps(cls.proof,indent=2)+'\n')
    def run_case(self,name,expected=97):self.assertEqual(subprocess.run([str(self.exe),name]).returncode,expected,name)
    def test_startup_before_native_dispatch(self):self.run_case('before',0)
    def test_startup_after_single_native_callback(self):self.run_case('after',0)
    def test_phase_slot2_and_budget_faults(self):self.run_case('phasepolicy',0)
    def test_startup_rank_fault(self):self.run_case('startup-rank')
    def test_startup_callback_fault(self):self.run_case('startup-func')
    def test_startup_argument_fault(self):self.run_case('startup-arg')
    def test_extra_early_callback_fault(self):self.run_case('startup-extra')
    def test_missing_callback_fault(self):self.run_case('startup-missing')
    def test_startup_phase_fault(self):self.run_case('startup-phase')
    def test_startup_debug_fault(self):self.run_case('startup-debug')
    def test_startup_subsystem_fault(self):self.run_case('startup-subsystem')
    def test_serial_before_no_device(self):self.run_case('serial-before',0)
    def test_serial_after_no_device(self):self.run_case('serial-after',0)
    def test_serial_device_fault(self):self.run_case('serial-device')
    def test_serial_soc_MMIO_fault(self):self.run_case('serial-soc')
    def test_serial_phase_fault(self):self.run_case('serial-wrongphase')
    def test_kprintf_before(self):self.run_case('kprintf-before',0)
    def test_kprintf_after(self):self.run_case('kprintf-after',0)
    def test_kprintf_callback_fault(self):self.run_case('kprintf-callback')
    def test_kprintf_serial_enable_fault(self):self.run_case('kprintf-serial')
    def test_kprintf_output_enable_fault(self):self.run_case('kprintf-enabled')
    def test_kprintf_progress_enable_fault(self):self.run_case('kprintf-progress')
    def test_kprintf_platform_fault(self):self.run_case('kprintf-platform')
if __name__=='__main__':unittest.main()
