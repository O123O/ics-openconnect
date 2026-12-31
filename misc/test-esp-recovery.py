"""Exercise the Android ESP recovery branch with a fake clock and UDP socket."""
from pathlib import Path
import subprocess
import tempfile

external = Path(__file__).resolve().parents[1] / 'external'
with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp)
    subprocess.run(['patch', '-s', '-o', str(src / 'esp.c'), str(external / 'openconnect/esp.c')],
                   input=('--- a/esp.c\n' + (external / 'gp-saml.patch').read_text()
                          .split('--- a/esp.c\n')[1].split('--- a/')[0]), text=True, check=True)
    subprocess.run(['patch', '-s', '-o', str(src / 'gpst.c'), str(external / 'openconnect/gpst.c')],
                   input=('--- a/gpst.c\n' + (external / 'gp-saml.patch').read_text()
                          .split('--- a/gpst.c\n')[1].split('--- a/')[0]), text=True, check=True)
    gpst = (src / 'gpst.c').read_text()
    setup = gpst[gpst.index('int gpst_setup('):gpst.index('static int retry_transport_error(')]
    esp = (src / 'esp.c').read_text()
    branch = esp[esp.index('if (vpninfo->dtls_need_reconnect)'):esp.index('if (vpninfo->dtls_state != DTLS_ESTABLISHED)')]
    rejection = esp[esp.index('/* On *real* errors'):esp.index('\n\t\t}', esp.index('/* On *real* errors'))]
    main = (external / 'openconnect/mainloop.c').read_text()
    deadline = main[main.index('int ka_check_deadline('):].split('\n}', 1)[0] + '\n}'
    code = '''
#include <assert.h>
#include <time.h>
#include <errno.h>
#define DTLS_SLEEPING 3
#define DTLS_SECRET 1
#define gpst_mainloop 42
#define vpn_progress(...) ((void)0)
static time_t clock_now;
#define time(x) clock_now
struct vpn;
struct proto {
    int tcp_mainloop;
    void (*udp_close)(struct vpn *);
    void (*udp_send_probes)(struct vpn *);
    void (*udp_shutdown)(struct vpn *);
};
struct vpn {
    struct proto *proto;
    int dtls_need_reconnect, reconnect_timeout, dtls_state, udp_probes_sent, dtls_attempt_period;
    int (*android_retry_allowed)(void *);
    void *cbdata;
    const char *quit_reason;
    int got_pause_cmd, trojan_interval, android_rebind_pending;
    time_t new_dtls_started, last_trojan;
    struct { time_t last_tx; } dtls_times;
};
static int sends;
static void close_udp(struct vpn *v) { v->dtls_state = DTLS_SLEEPING; }
static void probe(struct vpn *v) { assert(v->udp_probes_sent == ++sends); }
#define openconnect_info vpn
static int hip;
static int android_replace_tun(struct vpn *v) { assert(0); return -EIO; }
static int gpst_get_config(struct vpn *v) { v->dtls_state = DTLS_SECRET; return 0; }
static int check_and_maybe_submit_hip_report(struct vpn *v) { return hip; }
static int gpst_connect(struct vpn *v) { return 0; }
static int allowed(void *p) { return 1; }
static void shutdown_udp(struct vpn *v) { v->dtls_state = 0; }
''' + setup + deadline + '''
static int tick(struct vpn *vpninfo, int *timeout, int dead) {
    int work_done = 0;
    if (dead == 1) goto need_reconnect;
    while (dead == 2) {
''' + rejection + '''
    }
''' + branch + '''
    return 0;
}
int main(void) {
    struct proto gp = {gpst_mainloop, close_udp, probe, shutdown_udp};
    struct vpn pending = {.proto=&gp, .android_retry_allowed=allowed};
    hip = -EINTR;
    assert(gpst_setup(&pending) == -EINTR && !pending.dtls_state);
    hip = 0;
    pending.got_pause_cmd = 1;
    assert(!gpst_setup(&pending) && !pending.dtls_state);
    pending.got_pause_cmd = 0;
    assert(!gpst_setup(&pending) && pending.dtls_state == DTLS_SECRET);
    for (int mode = 0; mode < 4; mode++) {
        sends = 0;
        struct vpn v = {.proto=&gp, .udp_probes_sent=mode ? 27 : 3, .dtls_attempt_period=60,
                        .new_dtls_started=mode >= 2 ? 0 : 20, .dtls_times={99},
                        .dtls_state=mode >= 2 ? DTLS_SLEEPING : 2, .dtls_need_reconnect=mode == 1};
        if (mode == 3) v.reconnect_timeout = -1;
        for (int sec = 0; sec <= 5; sec++) {
            clock_now = 100 + sec;
            for (int repeat = 0; repeat < 2; repeat++) {
                int timeout = 60000;
                assert(!tick(&v, &timeout, mode == 3 && repeat ? 2 : (mode == 0 && !sec && !repeat)));
                assert(v.new_dtls_started == 100 && !v.dtls_need_reconnect);
                assert(sends == (sec < 5 ? sec + 1 : 5));
                if (sec < 5) assert(timeout == 1000);
                assert(ka_check_deadline(&timeout, clock_now, v.new_dtls_started + 5) == (sec == 5));
            }
        }
        int timeout = 60000;
        v.reconnect_timeout = -1;
        assert(tick(&v, &timeout, 1) == -ENETDOWN);
    }
}
'''
    subprocess.run(['cc', '-Wall', '-Werror', '-x', 'c', '-', '-o', str(src / 'test')],
                   input=code, text=True, check=True)
    subprocess.run([src / 'test'], check=True)
print('ESP recovery, resume and retry limits passed')
