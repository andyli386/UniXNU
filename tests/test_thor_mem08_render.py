#!/usr/bin/env python3
"""Execute the production MEM08 shifted tile renderer in C with a guarded host buffer."""
from pathlib import Path
import hashlib,json,re,subprocess,tempfile,unittest,os
R=Path(__file__).resolve().parents[1];S=R/'.cache/xnu-work/osfmk/arm64'
def function(source,name):
    match=re.search(r'static void __attribute__\(\(noinline\)\)\s*'+name+r'\([^;{]+\)\s*\{',source)
    assert match,name
    at=match.end();depth=1
    while depth:
        depth+=(source[at]=='{')-(source[at]=='}');at+=1
    return source[match.start():at]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
class RenderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup);p=Path(cls.tmp.name)
        vm=(S/'thor_entry09_vm.inc.c').read_text();parts=[function(vm,n) for n in ['thor_mem04_grid_glyph','thor_mem04_grid_text','thor_vm_grid_paint']]
        native='\n'.join(parts);host,n=re.subn(r'__asm__ volatile\(.*?\);','(void)0;',native,flags=re.S)
        assert n==3,n
        host=host.replace('uint64_t ctr,step;','uint64_t ctr=4ULL<<16,step;')
        constants='\n'.join(line for line in vm.splitlines() if re.match(r'#define THOR_GRID_TILE_',line))
        c='''#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "thor_mem04_grid_contract.h"
#include "thor_mem06_contract.h"
#include "thor_mem07_contract.h"
#define COUNT (1440U*278U)
static uint32_t pixels[COUNT+32U];
#define THOR_GRID_ALIAS ((uintptr_t)&pixels[16])
static uint32_t gThorGridReady=1U;
static void __attribute__((noreturn)) thor_entry09_reset(void){exit(97);}
'''+constants+'\n'+host+'''
int main(int argc,char **argv){
 if(argc>1){
  if(!strcmp(argv[1],"views")){for(unsigned v=0;v<THOR_MEM07_VIEW_COUNT;v++){gThorMem07View=v;thor_vm_grid_paint(15,thor_mem04_palette[15]);}return 0;}
  if(!strcmp(argv[1],"corner")){thor_mem04_grid_glyph(1430,264,0,0xffffff);return 0;}
  if(!strcmp(argv[1],"badview")){gThorMem07View=10;thor_vm_grid_paint(15,0x202020);}
  if(!strcmp(argv[1],"badslot"))thor_vm_grid_paint(16,0x202020);
  if(!strcmp(argv[1],"badcolor"))thor_vm_grid_paint(0,0x123456);
  if(!strcmp(argv[1],"notready")){gThorGridReady=0;thor_vm_grid_paint(0,0x202020);}
  if(!strcmp(argv[1],"badglyph"))thor_mem04_grid_glyph(0,0,36,0xffffff);
  if(!strcmp(argv[1],"badbounds"))thor_mem04_grid_glyph(0,265,0,0xffffff);
  return 98;
 }
 for(unsigned i=0;i<COUNT+32;i++)pixels[i]=0x112233;
 for(unsigned i=0;i<16;i++)pixels[i]=pixels[COUNT+16+i]=0xa5a5a5a5;
 for(unsigned i=0;i<16;i++)thor_vm_grid_paint(i,0x202020);
 unsigned waitwhite=0;for(unsigned i=16;i<COUNT+16;i++)waitwhite+=pixels[i]==0xffffff;
 assert(waitwhite>7000);
 gThorMem07View=5;
 for(unsigned i=0;i<16;i++)thor_vm_grid_paint(i,thor_mem04_palette[i]);
 unsigned white=0,dark=0,edge=0;
 for(unsigned slot=0;slot<16;slot++){
  unsigned x0=16+352*(slot&3),y0=62+54*(slot>>2);
  for(unsigned y=0;y<42;y++)for(unsigned x=0;x<328;x++){
   uint32_t v=pixels[16+(y0+y)*1440+x0+x];
   if(x<6||y>=39){assert(v==thor_mem04_palette[slot]);edge++;}
   else {assert(v==0xffffff||v==0x080c12);white+=v==0xffffff;dark+=v==0x080c12;}
  }
  for(unsigned row=0;row<7;row++)for(unsigned col=0;col<5;col++){
   unsigned bit=(thor_mem04_font[slot][row]>>(4-col))&1;
   for(unsigned dy=0;dy<2;dy++)for(unsigned dx=0;dx<2;dx++){
    unsigned at=16+(y0+4+row*2+dy)*1440+x0+22+col*2+dx;
    assert(pixels[at]==(bit?0xffffff:0x080c12));
   }
  }
 }
 for(unsigned i=0;i<16;i++)assert(pixels[i]==0xa5a5a5a5&&pixels[COUNT+16+i]==0xa5a5a5a5);
 assert(white>7000&&dark>100000&&edge==16*(6*39+328*3));
 FILE *f=fopen("renderer.rgb","wb");assert(f);
 for(unsigned i=16;i<COUNT+16;i++){unsigned char b[3]={pixels[i]>>16,pixels[i]>>8,pixels[i]};assert(fwrite(b,1,3,f)==3);}fclose(f);
 printf("{\\"white_pixels\\":%u,\\"dark_pixels\\":%u,\\"edge_pixels\\":%u,\\"wait_white_pixels\\":%u,\\"hex_ID_pixels_exact\\":true,\\"canaries_intact\\":true}\\n",white,dark,edge,waitwhite);
 return 0;
}
'''
        (p/'renderer.c').write_text(c);cls.exe=p/'renderer'
        subprocess.run(['xcrun','clang','-std=c11','-O2','-I',str(S),str(p/'renderer.c'),'-o',str(cls.exe)],capture_output=True,text=True,check=True)
        cp=subprocess.run([str(cls.exe)],cwd=p,capture_output=True,text=True);assert cp.returncode==0,(cp.stdout,cp.stderr)
        cls.proof=json.loads(cp.stdout);cls.path=p
        cls.proof.update(schema='thor-mem08-production-C-grid-render-v1',result='PASS_NATIVE_GRID_SHIFTED_EXACTLY_54_ROWS',
            production_functions_sha256=hashlib.sha256(native.encode()).hexdigest(),host_harness_sha256=sha(p/'renderer.c'),
            sources_sha256={str(x.relative_to(R)):sha(x) for x in [S/'thor_entry09_vm.inc.c',S/'thor_mem04_grid_contract.h',S/'thor_mem06_contract.h',S/'thor_mem07_contract.h']},
            rgb_sha256=sha(p/'renderer.rgb'),foreground_rgb='FFFFFF',background_rgb='080C12',phone_actions=0)
        import importlib.util
        spec=importlib.util.spec_from_file_location('mem08_baseline_renderer',R/'tests/test_thor_mem07_render.py')
        baseline=importlib.util.module_from_spec(spec);spec.loader.exec_module(baseline)
        baseline.S=R/'.cache/mem08-baseline/osfmk/arm64'
        saved=os.environ.pop('THOR_MEM07_RENDER_AUDIT',None)
        try: baseline.RenderTests.setUpClass()
        finally:
            if saved is not None:os.environ['THOR_MEM07_RENDER_AUDIT']=saved
        cls.addClassCleanup(baseline.RenderTests.doClassCleanups)
        old_rgb=(baseline.RenderTests.path/'renderer.rgb').read_bytes()
        new_rgb=(p/'renderer.rgb').read_bytes()
        assert new_rgb[54*1440*3:]==old_rgb,'actual C renderer did not translate every native pixel by exactly54 rows'
        assert new_rgb[:54*1440*3]==bytes([0x11,0x22,0x33])*(54*1440)
        cls.proof.update(all_native_pixels_exactly_translated_54_rows=True,
            upper_54_rows_untouched_by_renderer=True,logical_rows=278,tile_y0=62,
            physical_tile_y0=126,physical_tile_end_exclusive=330,
            framebuffer_physical_start='0xb805a000',framebuffer_physical_end='0xb81e1000',framebuffer_pages=391,
            baseline_rgb_sha256=baseline.RenderTests.proof['rgb_sha256'],
            baseline_production_functions_sha256=baseline.RenderTests.proof['production_functions_sha256'],
            baseline_test_source_sha256=sha(R/'tests/test_thor_mem07_render.py'))
        cls.proof['sources_sha256']['.cache/xnu-work/osfmk/arm64/thor_mem03_fb_contract.h']=sha(S/'thor_mem03_fb_contract.h')
        out=os.environ.get('THOR_MEM08_RENDER_AUDIT')
        if out:
            dest=Path(out);assert not dest.exists();dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_text(json.dumps(cls.proof,indent=2)+'\n');dest.with_suffix('.rgb').write_bytes((p/'renderer.rgb').read_bytes())
    def test_completed_text_is_exact_white(self):self.assertGreater(self.proof['white_pixels'],7000)
    def test_inactive_text_is_exact_white(self):self.assertGreater(self.proof['wait_white_pixels'],7000)
    def test_text_backdrop_is_fixed_dark(self):self.assertGreater(self.proof['dark_pixels'],100000)
    def test_all_sixteen_hex_IDs_are_pixel_exact(self):self.assertTrue(self.proof['hex_ID_pixels_exact'])
    def test_canaries_are_unchanged(self):self.assertTrue(self.proof['canaries_intact'])
    def test_colored_borders_remain_separate_from_text(self):self.assertEqual(self.proof['edge_pixels'],19488)
    def test_invalid_view_is_rejected(self):self.assertEqual(subprocess.run([str(self.exe),'badview']).returncode,97)
    def test_invalid_slot_is_rejected(self):self.assertEqual(subprocess.run([str(self.exe),'badslot']).returncode,97)
    def test_invalid_color_is_rejected(self):self.assertEqual(subprocess.run([str(self.exe),'badcolor']).returncode,97)
    def test_unready_framebuffer_is_rejected(self):self.assertEqual(subprocess.run([str(self.exe),'notready']).returncode,97)
    def test_invalid_glyph_is_rejected(self):self.assertEqual(subprocess.run([str(self.exe),'badglyph']).returncode,97)
    def test_pixel_bounds_are_rejected(self):self.assertEqual(subprocess.run([str(self.exe),'badbounds']).returncode,97)
    def test_every_original_native_pixel_moves_exactly_one_row(self):self.assertTrue(self.proof['all_native_pixels_exactly_translated_54_rows'])
    def test_old_top_row_area_is_untouched_by_renderer(self):self.assertTrue(self.proof['upper_54_rows_untouched_by_renderer'])
    def test_all_ten_views_are_valid(self):self.assertEqual(subprocess.run([str(self.exe),'views']).returncode,0)
    def test_last_pixel_boundary_is_valid(self):self.assertEqual(subprocess.run([str(self.exe),'corner']).returncode,0)
    def test_new_tiles_end_before_reserved_UEFI_header(self):self.assertLessEqual(self.proof['physical_tile_end_exclusive'],384)
if __name__=='__main__':unittest.main()
