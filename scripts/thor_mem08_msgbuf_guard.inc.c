static uint32_t gThorMem08BufBefore, gThorMem08ReaderBefore;
void __attribute__((noinline))
thor_mem08_msgbuf_state(uint32_t after)
{
    extern void thor_entry09_reset(void) __attribute__((noreturn));
    if (after > 1U || log_open || oslog_open || os_log_wakeup || kernel_firehose_addr ||
        msgbufp != &msgbuf || msgbuf.msg_magic != MSG_MAGIC ||
        msgbuf.msg_size != CONFIG_MSG_BSIZE || CONFIG_MSG_BSIZE != 131072U ||
        msgbuf.msg_bufc != smsg_bufc || msgbuf.msg_bufx < 0 || msgbuf.msg_bufr < 0 ||
        (uint32_t)msgbuf.msg_bufx >= CONFIG_MSG_BSIZE ||
        (uint32_t)msgbuf.msg_bufr >= CONFIG_MSG_BSIZE)
        thor_entry09_reset();
    if (!after) {
        if ((uint32_t)msgbuf.msg_bufx > CONFIG_MSG_BSIZE - 128U)
            thor_entry09_reset();
        thor_mem08_log_span_guard(&msgbuf, sizeof(msgbuf));
        thor_mem08_log_span_guard(smsg_bufc, sizeof(smsg_bufc));
        thor_mem08_log_span_guard(&gThorMem08BufBefore, sizeof(gThorMem08BufBefore));
        thor_mem08_log_span_guard(&gThorMem08ReaderBefore, sizeof(gThorMem08ReaderBefore));
        gThorMem08BufBefore = (uint32_t)msgbuf.msg_bufx;
        gThorMem08ReaderBefore = (uint32_t)msgbuf.msg_bufr;
    } else {
        uint32_t now = (uint32_t)msgbuf.msg_bufx;
        if (now < gThorMem08BufBefore + THOR_MEM08_LINE_BYTES ||
            now > gThorMem08BufBefore + THOR_MEM08_LOG_MAX_BYTES ||
            (uint32_t)msgbuf.msg_bufr != gThorMem08ReaderBefore ||
            memcmp(smsg_bufc + now - THOR_MEM08_LINE_BYTES,
                THOR_MEM08_LINE, THOR_MEM08_LINE_BYTES) != 0)
            thor_entry09_reset();
    }
}
