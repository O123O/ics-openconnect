"""Exercise the Android ESP recovery branch with a fake clock and UDP socket."""
from pathlib import Path
import subprocess
import tempfile

external = Path(__file__).resolve().parents[1] / 'external'
with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp)
    patch = (external / 'gp-saml.patch').read_text()
    for name in ('esp.c', 'gpst.c', 'mainloop.c', 'mtucalc.c'):
        header = f'--- a/{name}\n'
        diff = header + patch.split(header, 1)[1].split('--- a/', 1)[0]
        subprocess.run(['patch', '-s', '-o', str(src / name), str(external / 'openconnect' / name)],
                       input=diff, text=True, check=True)
    gpst = (src / 'gpst.c').read_text()
    mtu = (src / 'mtucalc.c').read_text()
    mtu = mtu[mtu.index('#define ESP_HEADER_SIZE'):] + gpst[gpst.index('static int gpst_esp_mtu('):gpst.index('static int gpst_get_config(')]
    resume = gpst[gpst.index('/* A retained ESP session'):gpst.index('vpninfo->dtls_state = DTLS_ESTABLISHED;')]
    setup = gpst[gpst.index('int gpst_setup('):gpst.index('static int retry_transport_error(')]
    fallback = gpst[gpst.index('case DTLS_SECRET:'):gpst.index('/* ... before we switch to HTTPS instead */')]
    esp = (src / 'esp.c').read_text()
    branch = esp[esp.index('if (vpninfo->dtls_need_reconnect)'):esp.index('if (vpninfo->dtls_state != DTLS_ESTABLISHED)')]
    rejection = esp[esp.index('/* On *real* errors'):esp.index('\n\t\t}', esp.index('/* On *real* errors'))]
    main = (src / 'mainloop.c').read_text()
    pause = main.split('openconnect_close_https(vpninfo, 0);', 1)[1].split('vpninfo->got_pause_cmd = 0;', 1)[0]
    deadline = main[main.index('int ka_check_deadline('):].split('\n}', 1)[0] + '\n}'
    code = '''
#include <assert.h>
#include <time.h>
#include <errno.h>
#include <netinet/in.h>
#define MAX_IV_SIZE 16
#define MAX(a,b) ((a) > (b) ? (a) : (b))
#define DTLS_SLEEPING 3
#define DTLS_SECRET 1
#define DTLS_DISABLED 2
#define DTLS_ESTABLISHED 6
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
    const char *quit_reason, *delay_tunnel_reason;
    int got_pause_cmd, trojan_interval, android_rebind_pending, android_esp_resume;
    int android_gp_auto_mtu, android_rebind_tun, reqmtu, basemtu, dtls_fd, ssl_fd, hmac_out_len;
    struct sockaddr *peer_addr;
    struct { int mtu; const char *addr6, *netmask6; } ip_info;
    time_t new_dtls_started, last_trojan;
    struct { time_t last_tx; } dtls_times;
};
static int sends;
static void close_udp(struct vpn *v) { v->dtls_state = DTLS_SLEEPING; }
static void probe(struct vpn *v) { assert(v->udp_probes_sent == ++sends); }
#define openconnect_info vpn
static int hip;
static int rebinds, rebind_result;
static int android_replace_tun(struct vpn *v) { rebinds++; return rebind_result; }
static int gpst_get_config(struct vpn *v) { v->dtls_state = DTLS_SECRET; return 0; }
static int check_and_maybe_submit_hip_report(struct vpn *v) { return hip; }
static int gpst_connect(struct vpn *v) { return 0; }
static int allowed(void *p) { return 1; }
static void shutdown_udp(struct vpn *v) { v->dtls_state = 0; }
static int udp_mtu, reads;
static int route_mtu(int fd, int level, int option, void *value, socklen_t *size) {
    assert(fd == 9 && *size == sizeof(int));
    assert((level == IPPROTO_IP && option == IP_MTU) ||
           (level == IPPROTO_IPV6 && option == IPV6_MTU));
    reads++;
    *(int *)value = udp_mtu;
    return udp_mtu ? 0 : -1;
}
#define getsockopt route_mtu
#define tun_is_up(v) 1
''' + mtu + '''
static int resume_esp(struct vpn *vpninfo) {
    int ret;
''' + resume + '''
    return 0;
use_https:
    return 1;
}
static void test_path_change(void) {
    struct sockaddr peer = {.sa_family=AF_INET};
    struct vpn v = {.peer_addr=&peer, .dtls_fd=9, .ssl_fd=-1, .hmac_out_len=16,
        .android_rebind_tun=1, .android_esp_resume=1, .android_gp_auto_mtu=1, .ip_info={1422}};
    udp_mtu = 1500;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1422 && !rebinds);
    peer.sa_family = AF_INET6;
    udp_mtu = 1472;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1374 && rebinds == 1);
    udp_mtu = 0;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1374 && rebinds == 1);
    peer.sa_family = AF_INET;
    udp_mtu = 1500;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1422 && rebinds == 2);
    v.android_gp_auto_mtu = 0;
    v.ip_info.mtu = 1350;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1350 && reads == 4 && rebinds == 2);
    v.android_gp_auto_mtu = 1;
    peer.sa_family = AF_INET6;
    udp_mtu = 1280;
    v.ip_info.addr6 = "2001:db8::5";
    assert(resume_esp(&v) == 1 && v.ip_info.mtu == 1280 && rebinds == 3);
    assert(!v.android_esp_resume);
    v.android_esp_resume = 1;
    v.ip_info.addr6 = NULL;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1182 && rebinds == 4);
    peer.sa_family = AF_INET;
    udp_mtu = 1200;
    assert(!resume_esp(&v) && v.ip_info.mtu == 1118 && rebinds == 5);
    udp_mtu = 600;
    assert(resume_esp(&v) == 1 && v.ip_info.mtu == 576 && rebinds == 6);
    v.android_esp_resume = 1;
    udp_mtu = 1500;
    rebind_result = -EIO;
    assert(resume_esp(&v) == -EIO);
}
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
static void pause_transport(struct vpn *vpninfo) {
''' + pause + '''
}
enum { WAIT, REFRESH, HTTPS };
static int fallback_action(struct vpn *vpninfo) {
    int remaining = 60000, *timeout = &remaining;
    switch (vpninfo->dtls_state) {
''' + fallback + '''
        return HTTPS;
    }
    assert(0);
do_reconnect:
    return REFRESH;
}
int main(void) {
    struct proto gp = {gpst_mainloop, close_udp, probe, shutdown_udp};
    test_path_change();
    struct vpn pending = {.proto=&gp, .android_retry_allowed=allowed};
    hip = -EINTR;
    assert(gpst_setup(&pending) == -EINTR && !pending.dtls_state);
    hip = 0;
    pending.got_pause_cmd = 1;
    assert(!gpst_setup(&pending) && !pending.dtls_state);
    pending.got_pause_cmd = 0;
    assert(!gpst_setup(&pending) && pending.dtls_state == DTLS_SECRET);
    clock_now = 100;
    assert(fallback_action(&pending) == HTTPS);
    pending.dtls_state = DTLS_ESTABLISHED;
    pause_transport(&pending);
    int remaining = 60000;
    assert(!tick(&pending, &remaining, 0));
    assert(fallback_action(&pending) == WAIT);
    clock_now += 5;
    assert(fallback_action(&pending) == REFRESH);
    assert(!gpst_setup(&pending));
    pending.new_dtls_started = clock_now;
    assert(fallback_action(&pending) == WAIT);
    clock_now += 5;
    assert(fallback_action(&pending) == HTTPS);
    // A second handoff while probing fresh keys must arm recovery again.
    pending.dtls_state = DTLS_SLEEPING;
    pause_transport(&pending);
    sends = 0;
    assert(!tick(&pending, &remaining, 0));
    assert(fallback_action(&pending) == WAIT);
    clock_now += 5;
    assert(fallback_action(&pending) == REFRESH);
    // Dead-peer detection can initiate recovery without a pause command.
    struct vpn dead = {.proto=&gp, .android_retry_allowed=allowed, .dtls_state=DTLS_ESTABLISHED};
    sends = 0;
    assert(!tick(&dead, &remaining, 1));
    assert(fallback_action(&dead) == WAIT);
    clock_now += 5;
    assert(fallback_action(&dead) == REFRESH);
    assert(!gpst_setup(&dead));
    dead.dtls_state = DTLS_SLEEPING;
    dead.new_dtls_started = clock_now;
    clock_now += 5;
    assert(!tick(&dead, &remaining, 2));
    assert(fallback_action(&dead) == HTTPS);
    struct vpn manual = {.proto=&gp, .dtls_state=DTLS_ESTABLISHED};
    pause_transport(&manual);
    assert(fallback_action(&manual) == HTTPS);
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
print('ESP recovery, resumed configuration refresh, HTTPS fallback and retry limits passed')
