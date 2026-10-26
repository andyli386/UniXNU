#!/usr/bin/env python3
"""Compile the actual MEM08 production log guards and inject host-side faults.

The log algorithm, hardware mappings and native ABI are checked by the linked
kernel audit. This test executes the guard functions extracted from those TUs;
only their machine/environment inputs are represented by host fixtures here.
"""
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(os.environ.get('THOR_MEM08_SOURCE_ROOT', Path(__file__).resolve().parents[1]))
SOURCE = ROOT / '.cache/xnu-work'
SHA = lambda b: hashlib.sha256(b).hexdigest()


def function_text(text, name):
    pattern = r'(?m)^' + re.escape(name) + r'\s*\([^;{}]*\)\s*\{'
    found = list(re.finditer(pattern, text))
    if len(found) != 1:
        raise AssertionError(f'{name}: expected one production definition, got {len(found)}')
    match = found[0]
    line_start = text.rfind('\n', 0, match.start()) + 1
    decl_start = text.rfind('\n', 0, line_start - 1) + 1
    declaration = text[decl_start:line_start]
    if not re.fullmatch(r'(?:static )?(?:void|int|uint32_t) (?:__attribute__\(\(noinline\)\))?\s*\n', declaration):
        if declaration.strip() not in ('static int', 'void', 'static void', 'uint32_t'):
            raise AssertionError(f'{name}: unfamiliar production declaration {declaration!r}')
    opening = text.index('{', match.start())
    depth = 1
    quoted = None
    escaped = False
    index = opening + 1
    while depth:
        ch = text[index]
        if quoted:
            if escaped:
                escaped = False
            elif ch == '\\':
                escaped = True
            elif ch == quoted:
                quoted = None
        elif ch in ('"', "'"):
            quoted = ch
        elif ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
        index += 1
    return text[decl_start:index]


PRELUDE = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
typedef uintptr_t vm_offset_t;
typedef enum { KCFormatUnknown=0, KCFormatStatic=1, KCFormatKCGEN=4,
               KCFormatFileset=3 } kc_format_t;
enum { KCKindPrimary=0, STARTUP_SUB_KPRINTF=4, STARTUP_DEBUG_NONE=0,
       LCK_TYPE_TICKET=0x44, LQ_MEM_STATE_READY=0, LQ_REQ_STATE_INVALID=0 };
#define CONFIG_MSG_BSIZE 131072U
#define MSG_MAGIC 0x063061U
static unsigned fixture_default_handle, fixture_other_handle;
#define OS_LOG_DEFAULT ((const void *)&fixture_default_handle)
static uint64_t fixture_daif=0x3c0U, fixture_span_calls;
static bool fixture_reject_span, fixture_oslog_safe, fixture_kc_ok=true;
static uint32_t fixture_atm, fixture_kind=KCFormatKCGEN;
static uintptr_t fixture_kc_base=UINT64_C(0xfffffff007004000);
static unsigned startup_phase=STARTUP_SUB_KPRINTF, startup_debug;
static bool oslog_disabled, oslog_boot_done;
static vm_offset_t kernel_firehose_addr;
uint64_t mach_absolutetime_asleep;
uint32_t timebase_validation;
vm_offset_t segLOWESTTEXT=UINT64_C(0xfffffff007004000);
static uint64_t rtclock_sec_divisor=19200000U, rtclock_usec_divisor=19U;
static struct { uint32_t numer, denom; } rtclock_timebase_const={625U,12U};
static struct { uint8_t fixture_private_bytes[128]; } os_log_mem;
typedef uint64_t *scalable_counter_t;
#define zpercpu_get(pointer) (pointer)
@COUNTER_FIXTURES@
static uint64_t fixture_counter_other;
static struct { uint8_t fixture_bytes[4096]; } firehose_boot_chunk __attribute__((unused));
static bool log_open, oslog_open, os_log_wakeup;
static char smsg_bufc[CONFIG_MSG_BSIZE], fixture_other_buffer[CONFIG_MSG_BSIZE];
static struct msgbuf_fixture {
    uint32_t msg_magic, msg_size;
    int32_t msg_bufx, msg_bufr;
    char *msg_bufc;
} msgbuf={MSG_MAGIC,CONFIG_MSG_BSIZE,16,3,smsg_bufc}, fixture_other_msgbuf;
static struct msgbuf_fixture *msgbufp=&msgbuf;
static struct ticket_fixture {
    unsigned lck_ticket_type;
    struct { unsigned lck_type, lck_valid, lck_is_pv, cticket, nticket; } tu;
    uint32_t lck_ticket_owner;
} log_lock={LCK_TYPE_TICKET,{LCK_TYPE_TICKET,1,0,3,3},0};
typedef struct queue_fixture {
    unsigned lq_ready,lq_suspend;
    size_t lq_mem_set,lq_mem_size,lq_cnt_mem_active,lq_cnt_mem_avail;
    void *lq_mem_handler,*lq_req_mem;
    unsigned lq_mem_state,lq_req_state;
} *log_queue_t;
static struct queue_fixture oslog_queue, fixture_other_queue;
static struct { bool ls_enabled; } log_stream;
static log_queue_t fixture_queue=&oslog_queue;
static uintptr_t fixture_pcpu_base;
#define PERCPU_GET(name) (fixture_queue)
#define PERCPU_GET_MASTER(name) (&name)
static uintptr_t current_percpu_base(void) { return fixture_pcpu_base; }
static bool oslog_is_safe(void) { return fixture_oslog_safe; }
static uint32_t atm_get_diagnostic_config(void) { return fixture_atm; }
static bool PE_get_primary_kc_format(kc_format_t *kind) {
    *kind=(kc_format_t)fixture_kind; return fixture_kc_ok;
}
static void *PE_get_kc_baseaddress(unsigned unused) {
    (void)unused; return (void *)fixture_kc_base;
}
void thor_entry09_reset(void) __attribute__((noreturn));
void thor_entry09_reset(void) { exit(97); }
void thor_mem08_log_span_guard(const void *pointer, uint64_t bytes) {
    (void)pointer; (void)bytes; fixture_span_calls++;
    if (fixture_reject_span) thor_entry09_reset();
}
'''


FIXTURES = r'''
/* This fixture supplies native-call effects between real production guards.
 * It is not a reimplementation of any guard or of the native os_log writer. */
static void fixture_dispatch(void) {
    thor_mem08_log_begin();
    thor_mem08_log_dispatch_guard(OS_LOG_DEFAULT,THOR_MEM08_LINE);
    __oslog_p_total_msgcount_early_storage++;
}
static void fixture_message(uint32_t newline) {
    fixture_dispatch();
    thor_mem08_log_message_guard(THOR_MEM08_LINE,1,1,0,-1,newline);
}
static void fixture_write(unsigned amount) {
    unsigned old=(unsigned)msgbuf.msg_bufx;
    assert(amount>=THOR_MEM08_LINE_BYTES && amount<=128);
    memset(smsg_bufc+old,'T',amount);
    memcpy(smsg_bufc+old+amount-THOR_MEM08_LINE_BYTES,
           THOR_MEM08_LINE,THOR_MEM08_LINE_BYTES);
    msgbuf.msg_bufx+=(int32_t)amount;
    __oslog_msgbuf_msgcount_early_storage++;
}
static void fixture_message_done(unsigned amount) {
    fixture_write(amount); thor_mem08_log_message_done();
}
static void fixture_to_dispatch_done(void) {
    fixture_message(1); fixture_message_done(36); thor_mem08_log_dispatch_done();
}
static void fixture_success(unsigned amount,uint32_t newline) {
    fixture_message(newline); fixture_message_done(amount);
    thor_mem08_log_dispatch_done(); thor_mem08_log_finished();
    thor_mem08_log_confirm();
    assert(gThorMem08LogPhase==4 && gThorMem08MessagePhase==2 && fixture_span_calls>0);
}
int main(int argc,char **argv) {
    assert(argc==2);
    char badline[THOR_MEM08_LINE_BYTES+1];
    memcpy(badline,THOR_MEM08_LINE,sizeof(badline)); badline[0]='X';
'''


# Each injected fault changes one controlled input of an otherwise valid path.
CASES = {
    'pipeline_with_timestamp_and_history': (0, 'fixture_success(36,1);'),
    'pipeline_without_timestamp': (0, 'fixture_success(20,0);'),
    'pipeline_max_accepted_append': (0, 'fixture_success(64,1);'),
    'pipeline_static_kernelcache': (0, 'fixture_kind=KCFormatStatic; fixture_success(36,1);'),
    'pipeline_at_buffer_reserve_boundary': (0, 'msgbuf.msg_bufx=CONFIG_MSG_BSIZE-128; fixture_success(64,1);'),
    'pipeline_counter_last_valid_increment': (0, '__oslog_p_total_msgcount_early_storage=UINT64_MAX-1; __oslog_msgbuf_msgcount_early_storage=UINT64_MAX-1; fixture_success(36,1);'),
    'repeat_confirm_is_readonly': (0, 'fixture_success(36,1); thor_mem08_log_confirm();'),
    'armed_getter_tracks_pipeline': (0, 'assert(thor_mem08_log_is_armed()==0); fixture_success(36,1); assert(thor_mem08_log_is_armed()==1);'),
    'unarmed_hooks_preserve_early_calls': (0, '''
        thor_mem08_log_dispatch_guard(NULL,NULL);
        thor_mem08_log_message_guard(NULL,8,9,7,8,9);
        thor_mem08_log_message_done(); thor_mem08_log_dispatch_done();
        assert(gThorMem08LogPhase==0 && gThorMem08MessagePhase==0 && fixture_span_calls==0);'''),
    'begin_repeated': (97, 'thor_mem08_log_begin(); thor_mem08_log_begin();'),
    'begin_stale_message_phase': (97, 'gThorMem08MessagePhase=1; thor_mem08_log_begin();'),
    'wrong_startup_phase': (97, 'startup_phase=5; thor_mem08_log_begin();'),
    'startup_debug_enabled': (97, 'startup_debug=1; thor_mem08_log_begin();'),
    'interrupt_mask_changed': (97, 'fixture_daif=0x340; thor_mem08_log_begin();'),
    'context_reported_safe': (97, 'fixture_oslog_safe=true; thor_mem08_log_begin();'),
    'oslog_disabled_changed': (97, 'oslog_disabled=true; thor_mem08_log_begin();'),
    'firehose_boot_done_changed': (97, 'oslog_boot_done=true; thor_mem08_log_begin();'),
    'atm_flags_changed': (97, 'fixture_atm=1; thor_mem08_log_begin();'),
    'kernel_firehose_allocated': (97, 'kernel_firehose_addr=1; thor_mem08_log_begin();'),
    'continuous_sleep_offset_changed': (97, 'mach_absolutetime_asleep=1; thor_mem08_log_begin();'),
    'seconds_divisor_zero': (97, 'rtclock_sec_divisor=0; thor_mem08_log_begin();'),
    'seconds_divisor_wrong': (97, 'rtclock_sec_divisor++; thor_mem08_log_begin();'),
    'microseconds_divisor_wrong': (97, 'rtclock_usec_divisor=20; thor_mem08_log_begin();'),
    'timebase_numer_wrong': (97, 'rtclock_timebase_const.numer=624; thor_mem08_log_begin();'),
    'timebase_denom_wrong': (97, 'rtclock_timebase_const.denom=13; thor_mem08_log_begin();'),
    'timebase_validation_enabled': (97, 'timebase_validation=1; thor_mem08_log_begin();'),
    'kernelcache_query_failed': (97, 'fixture_kc_ok=false; thor_mem08_log_begin();'),
    'kernelcache_unknown': (97, 'fixture_kind=KCFormatUnknown; thor_mem08_log_begin();'),
    'kernelcache_fileset': (97, 'fixture_kind=KCFormatFileset; thor_mem08_log_begin();'),
    'lowest_text_zero': (97, 'segLOWESTTEXT=0; thor_mem08_log_begin();'),
    'lowest_text_low_va': (97, 'segLOWESTTEXT=0x1000; fixture_kc_base=segLOWESTTEXT; thor_mem08_log_begin();'),
    'kernelcache_base_mismatch': (97, 'fixture_kc_base+=4096; thor_mem08_log_begin();'),
    'logmem_private_state_changed': (97, '((uint8_t *)&os_log_mem)[sizeof(os_log_mem)-1]=1; thor_mem08_log_begin();'),
    'physical_span_rejected': (97, 'fixture_reject_span=true; thor_mem08_log_begin();'),
    'outer_lock_type_wrong': (97, 'log_lock.lck_ticket_type=8; thor_mem08_log_begin();'),
    'inner_lock_type_wrong': (97, 'log_lock.tu.lck_type=8; thor_mem08_log_begin();'),
    'lock_invalid': (97, 'log_lock.tu.lck_valid=0; thor_mem08_log_begin();'),
    'lock_pv_enabled': (97, 'log_lock.tu.lck_is_pv=1; thor_mem08_log_begin();'),
    'lock_owned': (97, 'log_lock.lck_ticket_owner=1; thor_mem08_log_begin();'),
    'lock_tickets_unequal': (97, 'log_lock.tu.nticket++; thor_mem08_log_begin();'),
    'pcpu_base_changed': (97, 'fixture_pcpu_base=4096; thor_mem08_log_begin();'),
    'pcpu_queue_alias_changed': (97, 'fixture_queue=&fixture_other_queue; thor_mem08_log_begin();'),
    'queue_ready': (97, 'oslog_queue.lq_ready=1; thor_mem08_log_begin();'),
    'queue_suspended': (97, 'oslog_queue.lq_suspend=1; thor_mem08_log_begin();'),
    'queue_mem_set': (97, 'oslog_queue.lq_mem_set=1; thor_mem08_log_begin();'),
    'queue_mem_size': (97, 'oslog_queue.lq_mem_size=1; thor_mem08_log_begin();'),
    'queue_mem_active': (97, 'oslog_queue.lq_cnt_mem_active=1; thor_mem08_log_begin();'),
    'queue_mem_available': (97, 'oslog_queue.lq_cnt_mem_avail=1; thor_mem08_log_begin();'),
    'queue_handler_present': (97, 'oslog_queue.lq_mem_handler=&fixture_default_handle; thor_mem08_log_begin();'),
    'queue_request_present': (97, 'oslog_queue.lq_req_mem=&fixture_default_handle; thor_mem08_log_begin();'),
    'queue_mem_state_wrong': (97, 'oslog_queue.lq_mem_state=1; thor_mem08_log_begin();'),
    'queue_request_state_wrong': (97, 'oslog_queue.lq_req_state=1; thor_mem08_log_begin();'),
    'bsd_log_open': (97, 'log_open=true; thor_mem08_log_begin();'),
    'bsd_oslog_open': (97, 'oslog_open=true; thor_mem08_log_begin();'),
    'bsd_wakeup_pending': (97, 'os_log_wakeup=true; thor_mem08_log_begin();'),
    'msgbuf_pointer_changed': (97, 'msgbufp=&fixture_other_msgbuf; thor_mem08_log_begin();'),
    'msgbuf_magic_changed': (97, 'msgbuf.msg_magic++; thor_mem08_log_begin();'),
    'msgbuf_size_changed': (97, 'msgbuf.msg_size--; thor_mem08_log_begin();'),
    'msgbuf_storage_changed': (97, 'msgbuf.msg_bufc=fixture_other_buffer; thor_mem08_log_begin();'),
    'msgbuf_write_cursor_negative': (97, 'msgbuf.msg_bufx=-1; thor_mem08_log_begin();'),
    'msgbuf_read_cursor_negative': (97, 'msgbuf.msg_bufr=-1; thor_mem08_log_begin();'),
    'msgbuf_write_cursor_outside': (97, 'msgbuf.msg_bufx=CONFIG_MSG_BSIZE; thor_mem08_log_begin();'),
    'msgbuf_read_cursor_outside': (97, 'msgbuf.msg_bufr=CONFIG_MSG_BSIZE; thor_mem08_log_begin();'),
    'msgbuf_insufficient_nonwrapping_reserve': (97, 'msgbuf.msg_bufx=CONFIG_MSG_BSIZE-127; thor_mem08_log_begin();'),
    'msgbuf_invalid_after_selector': (97, 'thor_mem08_msgbuf_state(2);'),
    'total_counter_overflow': (97, '__oslog_p_total_msgcount_early_storage=UINT64_MAX; thor_mem08_log_begin();'),
    'message_counter_overflow': (97, '__oslog_msgbuf_msgcount_early_storage=UINT64_MAX; thor_mem08_log_begin();'),
    'dispatch_wrong_phase': (97, 'thor_mem08_log_begin(); gThorMem08LogPhase=3; thor_mem08_log_dispatch_guard(OS_LOG_DEFAULT,THOR_MEM08_LINE);'),
    'dispatch_wrong_handle': (97, 'thor_mem08_log_begin(); thor_mem08_log_dispatch_guard(&fixture_other_handle,THOR_MEM08_LINE);'),
    'dispatch_wrong_format': (97, 'thor_mem08_log_begin(); thor_mem08_log_dispatch_guard(OS_LOG_DEFAULT,badline);'),
    'dispatch_format_missing_terminator': (97, 'thor_mem08_log_begin(); memcpy(badline,THOR_MEM08_LINE,sizeof(badline)); badline[20]=1; thor_mem08_log_dispatch_guard(OS_LOG_DEFAULT,badline);'),
    'dispatch_stale_message_phase': (97, 'thor_mem08_log_begin(); gThorMem08MessagePhase=1; thor_mem08_log_dispatch_guard(OS_LOG_DEFAULT,THOR_MEM08_LINE);'),
    'dispatch_repeated': (97, 'fixture_dispatch(); thor_mem08_log_dispatch_guard(OS_LOG_DEFAULT,THOR_MEM08_LINE);'),
    'message_before_dispatch': (97, 'thor_mem08_log_begin(); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,1,0,-1,1);'),
    'message_wrong_format': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(badline,1,1,0,-1,1);'),
    'message_unsafe_flag': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,0,1,0,-1,1);'),
    'message_safe_not_bool': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,2,1,0,-1,1);'),
    'message_logging_flag_changed': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,0,0,-1,1);'),
    'message_logging_not_bool': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,2,0,-1,1);'),
    'message_driverkit_addcr_enabled': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,1,1,-1,1);'),
    'message_replay_pending': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,1,0,0,1);'),
    'message_newline_not_bool': (97, 'fixture_dispatch(); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,1,0,-1,2);'),
    'message_repeated': (97, 'fixture_message(1); thor_mem08_log_message_guard(THOR_MEM08_LINE,1,1,0,-1,1);'),
    'message_done_before_entry': (97, 'fixture_dispatch(); thor_mem08_log_message_done();'),
    'message_done_repeated': (97, 'fixture_message(1); fixture_message_done(36); thor_mem08_log_message_done();'),
    'message_tail_corrupted': (97, 'fixture_message(1); fixture_write(36); smsg_bufc[msgbuf.msg_bufx-1]=0; thor_mem08_log_message_done();'),
    'message_too_short': (97, 'fixture_message(1); msgbuf.msg_bufx+=19; thor_mem08_log_message_done();'),
    'message_too_long': (97, 'fixture_message(1); fixture_write(65); thor_mem08_log_message_done();'),
    'message_cursor_regressed': (97, 'fixture_message(1); msgbuf.msg_bufx--; thor_mem08_log_message_done();'),
    'message_reader_changed': (97, 'fixture_message(1); fixture_write(36); msgbuf.msg_bufr++; thor_mem08_log_message_done();'),
    'dispatch_done_before_message_done': (97, 'fixture_message(1); fixture_write(36); thor_mem08_log_dispatch_done();'),
    'dispatch_done_repeated': (97, 'fixture_to_dispatch_done(); thor_mem08_log_dispatch_done();'),
    'total_counter_missing_increment': (97, 'fixture_message(1); fixture_message_done(36); __oslog_p_total_msgcount_early_storage--; thor_mem08_log_dispatch_done();'),
    'total_counter_extra_increment': (97, 'fixture_message(1); fixture_message_done(36); __oslog_p_total_msgcount_early_storage++; thor_mem08_log_dispatch_done();'),
    'message_counter_missing_increment': (97, 'fixture_message(1); fixture_message_done(36); __oslog_msgbuf_msgcount_early_storage--; thor_mem08_log_dispatch_done();'),
    'message_counter_extra_increment': (97, 'fixture_message(1); fixture_message_done(36); __oslog_msgbuf_msgcount_early_storage++; thor_mem08_log_dispatch_done();'),
    'finished_before_dispatch_done': (97, 'fixture_message(1); fixture_message_done(36); thor_mem08_log_finished();'),
    'finished_repeated': (97, 'fixture_to_dispatch_done(); thor_mem08_log_finished(); thor_mem08_log_finished();'),
    'finished_message_phase_corrupted': (97, 'fixture_to_dispatch_done(); gThorMem08MessagePhase=1; thor_mem08_log_finished();'),
    'confirm_before_finished': (97, 'fixture_to_dispatch_done(); thor_mem08_log_confirm();'),
    'post_dispatch_lock_owned': (97, 'fixture_message(1); fixture_message_done(36); log_lock.lck_ticket_owner=1; thor_mem08_log_dispatch_done();'),
    'post_dispatch_queue_ready': (97, 'fixture_message(1); fixture_message_done(36); oslog_queue.lq_ready=1; thor_mem08_log_dispatch_done();'),
    'post_dispatch_mask_changed': (97, 'fixture_message(1); fixture_message_done(36); fixture_daif=0; thor_mem08_log_dispatch_done();'),
    'post_finish_counter_changed': (97, 'fixture_success(36,1); __oslog_msgbuf_msgcount_early_storage++; thor_mem08_log_confirm();'),
    'post_finish_buffer_changed': (97, 'fixture_success(36,1); smsg_bufc[msgbuf.msg_bufx-1]=0; thor_mem08_log_confirm();'),
    'post_finish_logmem_changed': (97, 'fixture_success(36,1); ((uint8_t *)&os_log_mem)[0]=1; thor_mem08_log_confirm();'),
    'post_finish_message_phase_corrupted': (97, 'fixture_success(36,1); gThorMem08MessagePhase=1; thor_mem08_log_confirm();'),
    'post_finish_startup_advanced': (97, 'fixture_success(36,1); startup_phase=5; thor_mem08_log_confirm();'),
    'total_counter_write_target_changed': (97, 'oslog_p_total_msgcount=&fixture_counter_other; thor_mem08_log_begin();'),
    'message_counter_write_target_changed': (97, 'oslog_msgbuf_msgcount=&fixture_counter_other; thor_mem08_log_begin();'),
    'other_log_counter_write_target_changed': (97, 'oslog_p_error_count=&fixture_counter_other; thor_mem08_log_begin();'),
    'queue_counter_write_target_changed': (97, 'log_queue_cnt_received=&fixture_counter_other; thor_mem08_log_begin();'),
    'last_queue_counter_write_target_changed': (97, 'log_queue_cnt_mem_failed=&fixture_counter_other; thor_mem08_log_begin();'),
    'post_dispatch_counter_write_target_changed': (97, 'fixture_message(1); fixture_message_done(36); oslog_p_total_msgcount=&fixture_counter_other; thor_mem08_log_dispatch_done();'),
    'stream_state_disabled_target_valid': (0, 'thor_mem08_stream_state(); assert(fixture_span_calls==1);'),
    'stream_enabled_before_dispatch': (97, 'log_stream.ls_enabled=true; thor_mem08_log_begin();'),
    'stream_drop_counter_write_target_changed': (97, 'oslog_s_dropped_msgcount=&fixture_counter_other; thor_mem08_log_begin();'),
    'stream_drop_counter_write_target_null': (97, 'oslog_s_dropped_msgcount=NULL; thor_mem08_log_begin();'),
    'stream_drop_counter_span_rejected': (97, 'fixture_reject_span=true; thor_mem08_stream_state();'),
    'other_stream_counters_are_unreachable': (0, 'oslog_s_total_msgcount=&fixture_counter_other; oslog_s_error_count=&fixture_counter_other; fixture_success(36,1);'),
    'post_dispatch_stream_enabled': (97, 'fixture_message(1); fixture_message_done(36); log_stream.ls_enabled=true; thor_mem08_log_dispatch_done();'),
    'post_finish_stream_counter_target_changed': (97, 'fixture_success(36,1); oslog_s_dropped_msgcount=&fixture_counter_other; thor_mem08_log_confirm();'),
}


class ProductionLogGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = {
            'header': 'osfmk/arm64/thor_mem08_log_contract.h',
            'log_inc': 'osfmk/arm64/thor_mem08_log.inc.c',
            'log_tu': 'libkern/os/log.c',
            'printf_tu': 'osfmk/kern/printf.c',
            'msgbuf_tu': 'bsd/kern/subr_log.c',
            'queue_tu': 'libkern/os/log_queue.c',
            'clock_tu': 'osfmk/arm/rtclock.c',
            'stream_tu': 'bsd/kern/subr_log_stream.c',
            'lock_constants': 'osfmk/kern/locks_internal.h',
            'kc_constants': 'pexpert/pexpert/pexpert.h',
            'msgbuf_constants': 'bsd/sys/msgbuf.h',
            'firehose_constants': 'libkern/firehose/chunk_private.h',
        }
        raw = {key: (SOURCE / relative).read_bytes() for key, relative in paths.items()}
        texts = {key: value.decode() for key, value in raw.items()}
        scripts = ROOT / 'scripts'
        contract = (scripts / 'thor_mem08_log_contract.h').read_bytes()
        if contract != raw['header']:
            raise AssertionError('Tracked/compiled log contract differs')
        if (scripts / 'thor_mem08_log.inc.c').read_bytes() != raw['log_inc']:
            raise AssertionError('Tracked/compiled production log implementation differs')
        if '#include <arm64/thor_mem08_log.inc.c>' not in texts['log_tu']:
            raise AssertionError('Production log TU no longer includes its audited implementation')
        for key, pattern in [('lock_constants', r'LCK_TYPE_TICKET\s*=\s*0x44\b'),
                             ('kc_constants', r'KCFormatKCGEN\s*=\s*4\b'),
                             ('msgbuf_constants', r'#define MSG_MAGIC\s+0x063061\b'),
                             ('firehose_constants', r'#define FIREHOSE_CHUNK_SIZE\s+4096ul\b')]:
            if not re.search(pattern, texts[key]):
                raise AssertionError('Host fixture constant requires native-source review: ' + key)
        parts = {}
        for key, stem in [('printf_tu', 'printf'), ('msgbuf_tu', 'msgbuf'),
                          ('queue_tu', 'queue'), ('clock_tu', 'clock'),
                          ('stream_tu', 'stream')]:
            fragment = (scripts / f'thor_mem08_{stem}_guard.inc.c').read_text().strip()
            if fragment not in texts[key]:
                raise AssertionError(f'Production {stem} TU differs from tracked guard fragment')
            parts[stem] = fragment
        private_include = '#include <kern/locks_internal.h>\n'
        if parts['printf'].count(private_include) != 1:
            raise AssertionError('Unexpected private lock include form; review host fixture')
        parts['printf'] = parts['printf'].replace(private_include, '')
        functions = {}
        function_sources = {}
        for key in ['header', 'printf_tu', 'msgbuf_tu', 'queue_tu', 'clock_tu', 'stream_tu', 'log_inc']:
            names = re.findall(r'(?m)^(thor_mem08_\w+)\s*\([^;{}]*\)\s*\{', texts[key])
            for name in names:
                if name in functions:
                    raise AssertionError('Production function unexpectedly duplicated: ' + name)
                functions[name] = function_text(texts[key], name)
                function_sources[name] = paths[key]
        required = {'thor_mem08_message_policy', 'thor_mem08_log_common',
                    'thor_mem08_log_begin', 'thor_mem08_log_dispatch_guard',
                    'thor_mem08_log_message_guard', 'thor_mem08_log_message_done',
                    'thor_mem08_log_dispatch_done', 'thor_mem08_log_finished',
                    'thor_mem08_log_confirm', 'thor_mem08_msgbuf_state',
                    'thor_mem08_log_lock_state', 'thor_mem08_log_queue_state',
                    'thor_mem08_clock_state', 'thor_mem08_stream_state'}
        if not required.issubset(functions):
            raise AssertionError('Production guard function missing')
        counters = sorted(set(name for key in ['log_tu', 'queue_tu', 'stream_tu'] for name in
                              re.findall(r'(?m)^SCALABLE_COUNTER_DEFINE\(\s*(\w+)\s*\)', texts[key])))
        guarded_counters = sorted(set(
            re.findall(r'THOR_MEM08_COUNTER_TARGET\((\w+)\);', texts['log_inc']) +
            re.findall(r'THOR_MEM08_QUEUE_COUNTER\((\w+)\);', parts['queue']) +
            re.findall(r'zpercpu_get\((\w+)\)', parts['stream'])))
        if len(counters) != 31 or len(guarded_counters) != 27 or not set(guarded_counters).issubset(counters):
            raise AssertionError('Native reachable counter target inventory requires review')
        counter_fixture = []
        for name in counters:
            value = 7 if name == 'oslog_p_total_msgcount' else 5 if name == 'oslog_msgbuf_msgcount' else 0
            counter_fixture.append(f'static uint64_t __{name}_early_storage __attribute__((unused))={value}U;')
            counter_fixture.append(f'static scalable_counter_t {name} __attribute__((unused))=&__{name}_early_storage;')
        if not {'oslog_p_total_msgcount', 'oslog_msgbuf_msgcount', 'log_queue_cnt_received'}.issubset(counters):
            raise AssertionError('Native counter fixture discovery incomplete')
        native = texts['log_inc']
        include = '#include <arm/rtclock.h>\n'
        asm = '__asm__ volatile("mrs %0, daif" : "=r"(daif));'
        if native.count(include) not in (0, 1) or native.count(asm) != 1:
            raise AssertionError('Unexpected production DAIF/include form; review substitutions')
        native = native.replace(include, '').replace(asm, 'daif = fixture_daif;')
        prelude = PRELUDE.replace('@COUNTER_FIXTURES@', '\n'.join(counter_fixture))
        harness = prelude + '\n' + texts['header'] + '\n' + parts['printf'] + '\n'
        harness += parts['msgbuf'] + '\n' + parts['queue'] + '\n' + parts['clock'] + '\n'
        harness += parts['stream'] + '\n' + native + '\n' + FIXTURES
        for name, (_, statements) in CASES.items():
            harness += f'    if (!strcmp(argv[1], "{name}")) {{ {statements} return 0; }}\n'
        harness += '    return 98;\n}\n'
        cls._temp = tempfile.TemporaryDirectory(prefix='thor-mem08-log-guards-')
        directory = Path(cls._temp.name)
        source_file = directory / 'production-log-guards.c'
        cls.exe = directory / 'production-log-guards'
        source_file.write_text(harness)
        compiler = ['xcrun', 'clang'] if shutil.which('xcrun') else ['clang']
        compiler_env = {name: os.environ[name] for name in
                        ['HOME', 'PATH', 'USER', 'LOGNAME', 'TMPDIR', 'LANG']
                        if name in os.environ}
        compiler_env['LC_ALL'] = 'C'
        if compiler[0] == 'xcrun':
            compiler_env['DEVELOPER_DIR'] = '/Applications/Xcode.app/Contents/Developer'
        command = compiler + ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                              str(source_file), '-o', str(cls.exe)]
        result = subprocess.run(command, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=compiler_env)
        if result.returncode:
            raise AssertionError('Production guard harness did not compile:\n' + result.stderr)
        cls.results = []
        cls.proof = {
            'schema': 'thor-mem08-production-C-log-guards-v1',
            'result': 'PASS_NATIVE_LOG_GUARDS_WITH_FAULTS',
            'source_root': str(ROOT.resolve()),
            'source_sha256': {paths[key]: SHA(value) for key, value in raw.items()},
            'production_function_sha256': {name: SHA(value.encode()) for name, value in functions.items()},
            'production_function_sources': function_sources,
            'harness_sha256': SHA(harness.encode()),
            'test_source_sha256': SHA(Path(__file__).read_bytes()),
            'substitutions': [
                'One production MRS DAIF assembly statement is replaced with a controlled uint64_t input.',
                'thor_mem08_log_span_guard is a recording/fault-injectable hardware-AT/SP stub; its native body is not claimed as host-executed.',
                'Host fixture types/globals and controlled helper return values represent the private XNU environment; no native ABI equivalence is claimed.',
                'Host zpercpu_get uses controlled pointer inputs; all early-storage counter fixture names are discovered from the actual production SCALABLE_COUNTER_DEFINE declarations.',
                'The private locks_internal.h include is represented by host types and the verified native LCK_TYPE_TICKET constant; production function text is unchanged.',
                'A fixture supplies native logging effects between actual guards: counters, bounded msgbuf append, and tail bytes; it does not execute or replace a production guard.',
                'The native log algorithm, caller CFG, architecture accesses and stack bounds require the separate linked-kernel audit.',
            ],
            'production_function_count': len(functions),
            'counter_fixture_symbols': counters,
            'guarded_counter_symbols': guarded_counters,
            'counter_fixture_count': len(counters),
            'guarded_counter_count': len(guarded_counters),
            'compiler': compiler,
            'compiler_environment': 'ordinary identity/path/temp context only, fixed C locale, explicit Xcode when present; implicit compiler/include/link overrides excluded',
            'phone_actions': 0,
        }

    @classmethod
    def tearDownClass(cls):
        cls._temp.cleanup()


def install_case(name, expected):
    def run_case(self):
        result = subprocess.run([str(self.exe), name], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.results.append({'case': name, 'expected_exit': expected, 'actual_exit': result.returncode})
        self.assertEqual(result.returncode, expected, name + '\n' + result.stderr)
    run_case.__name__ = 'test_' + name
    setattr(ProductionLogGuardTests, run_case.__name__, run_case)


for _name, (_expected, _) in CASES.items():
    install_case(_name, _expected)


if __name__ == '__main__':
    program = unittest.main(exit=False)
    if not program.result.wasSuccessful():
        raise SystemExit(1)
    destination = os.environ.get('THOR_MEM08_LOG_AUDIT')
    if destination:
        proof = dict(ProductionLogGuardTests.proof,
                     tests_run=program.result.testsRun,
                     cases=sorted(ProductionLogGuardTests.results, key=lambda value: value['case']))
        if proof['tests_run'] != len(CASES) or len(proof['cases']) != len(CASES):
            raise AssertionError('Incomplete production guard execution')
        with Path(destination).open('x') as output:
            output.write(json.dumps(proof, indent=2) + '\n')
