"""Test gateway address replacement and bounded TCP attempts using a simulated TUN."""
from pathlib import Path
import subprocess
import tempfile

external = Path(__file__).resolve().parents[1] / 'external'
with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp)
    subprocess.run(['patch', '-s', '-o', str(src / 'ssl.c'), str(external / 'openconnect/ssl.c')],
                   input=('--- a/ssl.c\n' + (external / 'gp-saml.patch').read_text()
                          .split('--- a/ssl.c\n')[1].split('--- a/')[0]), text=True, check=True)
    ssl = (src / 'ssl.c').read_text()
    connect = ssl[ssl.index('static int android_watch_tun'):ssl.index('int cancellable_accept')]
    peer = ssl[ssl.index('int udp_sockaddr('):ssl.index('int udp_connect(')]
    retry = ssl[ssl.index('int ssl_reconnect('):ssl.index('int cancellable_gets(')]
    code = r'''
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <time.h>
struct openconnect_info {
    int tun_fd, android_dns, got_pause_cmd, got_cancel_cmd;
    int (*android_retry_allowed)(void *), (*android_refresh_peer)(void *);
    int reconnect_timeout, reconnect_interval, dtls_state;
    void *dtls_pkt, *tun_pkt;
    void (*reconnected)(void *);
    struct protocol { int (*tcp_connect)(struct openconnect_info *); } *proto;
    int64_t android_io_deadline;
    void *cbdata, *quit_reason, *proxy;
    int ssl_fd, dtls_fd, dtls_tos_proto, dtls_tos_optname, dtls_pass_tos;
    struct sockaddr *peer_addr, *dtls_addr;
    int peer_addrlen;
    struct {
        char *gateway_addr;
    } ip_info;
    char *unique_hostname;
    void (*protect_socket)(void *, int);
};
static int count = 0, sec = 10, cancel = 0, deadline = 18;
#define vpn_progress(...) ((void)0)
#define vpn_perror(...) ((void)0)
#define set_sock_nonblock(fd) 0
#define TUN_RECOVERY 2
#define tun_mainloop(vpn, timeout, rd, work) (++count)
#define cmd_fd_set(v, r, m) ((void)0)
#define is_cancel_pending(v, s) cancel
#define connect(...) (-1)
#define connect_pending() 1
#define clock_gettime(clk, ts) (*(ts) = (struct timespec){.tv_sec = sec})
static int mockselect(int nfds, fd_set *rd, fd_set *wr, fd_set *ex, struct timeval *tv) {
    assert(tv && tv->tv_sec == deadline - sec && tv->tv_usec == 0);
    assert(FD_ISSET(10, rd));
    FD_CLR(8, rd);
    FD_ZERO(wr);
    sec++;
    return 1;
}
#define select mockselect
#define tun_is_up(v) 1
#define openconnect_close_https(...) ((void)0)
#define script_config_tun(...) ((void)0)
#define free_pkt(...) ((void)0)
#define DTLS_DISABLED 0
#define DTLS_NOSECRET 1
#define RECONNECT_INTERVAL_MAX 60
static int attempts, polls;
static int allowed(void *unused) { return attempts < 3; }
static int fail_connect(struct openconnect_info *v) {
    assert(++attempts <= 3);
    return -ECONNRESET;
}
static void poll_cmd_fd(struct openconnect_info *v, int delay) {
    ++polls;  /* Return immediately as if awakened early after suspend. */
}
''' + connect + peer + retry + r'''
int main(void) {
    struct protocol mock = {.tcp_connect = fail_connect};
    struct openconnect_info gp = {.proto = &mock, .android_retry_allowed = allowed,
                                   .reconnect_interval = 10, .reconnect_timeout = 10};
    assert(ssl_reconnect(&gp) == -ETIMEDOUT);
    assert(attempts == 3 && polls == 3);
    attempts = polls = 0;
    gp.android_retry_allowed = NULL;
    assert(ssl_reconnect(&gp) == -ECONNRESET);
    assert(attempts == 2 && polls == 1);
    struct openconnect_info v = {
        .tun_fd = 10, .android_retry_allowed = allowed, .android_dns = 1, .ssl_fd = -1, .dtls_fd = -1};
    assert(cancellable_connect(&v, 8, NULL, 0) == -ETIMEDOUT);
    assert(count == 8 && sec == 18);
    cancel = 1;
    sec = 10;
    assert(cancellable_connect(&v, 8, NULL, 0) == -EINTR);
    cancel = 0;
    sec = 10;
    count = 0;
    deadline = 30;
    android_gp_begin_io(&v);
    assert(android_gp_wait(&v, 8, 0) == -ETIMEDOUT);
    assert(count == 20 && sec == 30);
    sec = 10;
    assert(android_gp_wait(&v, 8, 1) == -ETIMEDOUT);
    assert(count == 40 && sec == 30);
    struct sockaddr_in *v4 = calloc(1, sizeof(*v4));
    v4->sin_family = AF_INET;
    v4->sin_port = htons(8443);
    v.peer_addr = (void *)v4;
    v.peer_addrlen = sizeof(*v4);
    assert(udp_sockaddr(&v, 4501) == 0);
    unsigned char a[16];
    assert(inet_pton(AF_INET6, "64:ff9b::c000:209", a) == 1);
    assert(gpst_android_update_peer(&v, a, 16) == 0);
    assert(v.peer_addrlen == sizeof(struct sockaddr_in6));
    assert(v.peer_addr->sa_family == AF_INET6 && v.dtls_addr->sa_family == AF_INET6);
    assert(((struct sockaddr_in6 *)v.peer_addr)->sin6_port == htons(8443));
    assert(((struct sockaddr_in6 *)v.dtls_addr)->sin6_port == htons(4501));
    assert(!memcmp(&((struct sockaddr_in6 *)v.dtls_addr)->sin6_addr, a, 16));
    v.dtls_fd = 55;
    assert(gpst_android_update_peer(&v, a, 4) == -EINVAL);
    v.dtls_fd = -1;
    assert(inet_pton(AF_INET, "192.0.2.9", a) == 1);
    assert(gpst_android_update_peer(&v, a, 4) == 0);
    assert(v.peer_addrlen == sizeof(struct sockaddr_in));
    assert(v.peer_addr->sa_family == AF_INET && v.dtls_addr->sa_family == AF_INET);
    assert(((struct sockaddr_in *)v.peer_addr)->sin_port == htons(8443));
    assert(((struct sockaddr_in *)v.dtls_addr)->sin_port == htons(4501));
    assert(!memcmp(&((struct sockaddr_in *)v.dtls_addr)->sin_addr, a, 4));
    free(v.peer_addr);
    free(v.dtls_addr);
    free(v.ip_info.gateway_addr);
    free(v.unique_hostname);
    puts("Native peer update (v4-v6-v4), TCP/UDP ports, connect timeout, cancellation and TUN "
         "service passed");
}
'''
    (src / 'transport.c').write_text(code)
    subprocess.run(['cc', '-O1', str(src / 'transport.c'), '-o', str(src / 'transport')], check=True)
    subprocess.run([str(src / 'transport')], check=True)
