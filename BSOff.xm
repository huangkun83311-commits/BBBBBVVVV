extern "C" int BSHook(void *target, void *replacement, void **origOut);
// BSOff.xm —— off 拦截层（1:1 行为版）
// 四层：进程内应答 / 改道 / 阻断 / 出站白名单
// 与 BSNet.xm 的钩子共用一条判定链，避免两套 hook 互相覆盖。
// 状态文件：DATA_DIR/.bs_off_state     应答捕获：DATA_DIR/.bs_off_key

#import <Foundation/Foundation.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <errno.h>
#import <dlfcn.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <time.h>
#import <sys/time.h>
#import <stdarg.h>
#import <pthread.h>
#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
#include "fishhook.h"

#define OFF_CONF      "/var/mobile/Media/bs_pull.conf"
#define OFF_CONF2     "/var/mobile/Media/BetaScreenTYMDESUJCX8T/bs_pull.conf"
#define OFF_DIR       "/var/mobile/Media/BetaScreenTYMDESUJCX8T"
#define OFF_STATE     OFF_DIR "/.bs_off_state"
#define OFF_KEYPATH   OFF_DIR "/.bs_off_key"
#define OFF_PLIST     OFF_DIR "/app.plist"
#define OFF_LOG       "/var/mobile/Media/bs_unlock.log"

// U1 = 被接管的中心地址；X1 = 竞品地址；X2 = 竞品域名
#define OFF_U1        "60.204.159.47"
#define OFF_X1        "43.154.19.236"
#define OFF_X2        "beibeiplay.com"

static char     o_statip[64];
static int      o_statport   = 0;
static int      o_photoport  = 0;
static int      o_offstall   = 0;   // 1 = 放弃进程内应答，改走 s2 改道
static int      o_blockvps   = 1;
static int      o_egress     = 0;
static int      o_enable     = 1;

static uint32_t o_ip_u1 = 0, o_ip_x1 = 0, o_ip_stat = 0, o_ip_pc = 0;
static int      o_ready = 0;
static long     o_hits  = 0;

// 捕获到的 key（SecKeyEncrypt 明文）
static unsigned char o_key[32];
static int           o_keylen = 0;
static int           o_keypad = 0;
static int           o_keyok  = 0;

// ---------------- 日志 ----------------
void OffLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *body = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    struct timeval tv; gettimeofday(&tv, NULL);
    NSString *line = [NSString stringWithFormat:@"[%ld.%03d] %@\n",
                      (long)tv.tv_sec, (int)(tv.tv_usec / 1000), body];
    FILE *f = fopen(OFF_LOG, "a");
    if (f) { fwrite([line UTF8String], 1, [line length], f); fclose(f); }
}

// ---------------- 配置 ----------------
static void OffConfOne(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        while (*k == ' ' || *k == '\t') k++;
        while (*v == ' ' || *v == '\t') v++;
        char *nl = strpbrk(v, "\r\n"); if (nl) *nl = 0;
        if      (!strcmp(k, "statip"))    { strncpy(o_statip, v, sizeof(o_statip) - 1); }
        else if (!strcmp(k, "statport"))  o_statport  = atoi(v);
        else if (!strcmp(k, "photoport")) o_photoport = atoi(v);
        else if (!strcmp(k, "offstall"))  o_offstall  = atoi(v);
        else if (!strcmp(k, "blockvps"))  o_blockvps  = atoi(v);
        else if (!strcmp(k, "egress"))    o_egress    = atoi(v);
        else if (!strcmp(k, "enable"))    o_enable    = atoi(v);
        else if (!strcmp(k, "statip2"))   { }
    }
    fclose(f);
}

static uint32_t OffIp4(const char *s) {
    struct in_addr a; a.s_addr = 0;
    if (s && s[0] && inet_pton(AF_INET, s, &a) == 1) return a.s_addr;
    return 0;
}

// app.plist 里的中心 IP（<key>ip</key><string>…</string>）
static void OffPcIpFromPlist(void) {
    o_ip_pc = 0;
    NSString *x = [NSString stringWithContentsOfFile:@OFF_PLIST encoding:NSUTF8StringEncoding error:nil];
    if (!x) return;
    NSRange k = [x rangeOfString:@"<key>ip</key>"];
    if (k.location == NSNotFound) return;
    NSRange s1 = [x rangeOfString:@"<string>" options:0 range:NSMakeRange(k.location, [x length] - k.location)];
    if (s1.location == NSNotFound) return;
    NSRange s2 = [x rangeOfString:@"</string>" options:0 range:NSMakeRange(s1.location, [x length] - s1.location)];
    if (s2.location == NSNotFound) return;
    NSString *ip = [x substringWithRange:NSMakeRange(s1.location + s1.length, s2.location - s1.location - s1.length)];
    ip = [ip stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    o_ip_pc = OffIp4([ip UTF8String]);
}

static pthread_mutex_t g_off_lock = PTHREAD_MUTEX_INITIALIZER;
void OffConfLoad(void) {
    if (o_ready) return;
    pthread_mutex_lock(&g_off_lock);
    if (o_ready) { pthread_mutex_unlock(&g_off_lock); return; }
    @autoreleasepool {
    strcpy(o_statip, "");
    o_statport = 0; o_photoport = 0; o_offstall = 0; o_blockvps = 1; o_egress = 0; o_enable = 1;
    OffLog(@"[p1] conf2 begin");
    /*BISECT*/ // OffConfOne(OFF_CONF2);
    OffLog(@"[p2] conf2 done");
    /*BISECT*/ // OffConfOne(OFF_CONF);
    OffLog(@"[p3] conf done");
    /*BISECT*/ // OffPcIpFromPlist();

    OffLog(@"[p4] plist done");
    o_ip_u1   = OffIp4(OFF_U1);
    OffLog(@"[p5] u1 done");
    o_ip_x1   = OffIp4(OFF_X1);
    OffLog(@"[p6] x1 done");
    o_ip_stat = OffIp4(o_statip);
    OffLog(@"[p7] stat done");
    o_ready = 1;
    }
    pthread_mutex_unlock(&g_off_lock);

    OffLog(@"[conf] off armed u1=%s x1=%s x2=%s stat=%s:%d/%d offstall=%d blockvps=%d egress=%d pc=%s",
           OFF_U1, OFF_X1, OFF_X2, o_statip[0] ? o_statip : "(empty)",
           o_statport, o_photoport, o_offstall, o_blockvps, o_egress,
           o_ip_pc ? inet_ntoa((struct in_addr){ o_ip_pc }) : "(none)");
}

const char *OffIpStr(uint32_t be) {
    static char b[24];
    struct in_addr a; a.s_addr = be;
    inet_ntop(AF_INET, &a, b, sizeof(b));
    return b;
}

// ---------------- 判定 ----------------
int  OffHit(void)          { return (int)(++o_hits); }
int  OffStalled(void)      { OffConfLoad(); return o_offstall; }
int  OffEnabled(void)      { OffConfLoad(); return o_enable; }
int  OffBlockOn(void)      { OffConfLoad(); return o_blockvps; }
uint32_t OffU1(void)       { OffConfLoad(); return o_ip_u1; }
uint32_t OffX1(void)       { OffConfLoad(); return o_ip_x1; }
const char *OffStatIp(void){ OffConfLoad(); return o_statip; }
int  OffStatPort(void)     { OffConfLoad(); return o_statport; }
int  OffPhotoPort(void)    { OffConfLoad(); return o_photoport; }

// 白名单：中心、U1、X1、回环、PC
int OffAllowPcNet(uint32_t be) {
    OffConfLoad();
    if (be == o_ip_u1 || be == o_ip_x1 || be == o_ip_stat || be == o_ip_pc) return 1;
    uint32_t h = ntohl(be);
    if ((h >> 24) == 127) return 1;
    if (h == 0) return 1;
    return 0;
}

// 出站拒绝（egress 层）
int OffDeny(uint32_t be, int port, const char *who) {
    OffConfLoad();
    if (!o_egress) return 0;
    if (OffAllowPcNet(be)) return 0;
    OffLog(@"[off] egress %s %s:%d denied (not in allowlist) (#%d)",
           who, OffIpStr(be), port, OffHit());
    return 1;
}

// ---------------- 状态文件 ----------------
// 文本格式：`%ld %s %d %ld` = 时间 事件 结果 端口
void OffStateWrite(const char *evt, int res, int port) {
    FILE *f = fopen(OFF_STATE, "a");
    if (!f) return;
    fprintf(f, "%ld %s %d %d\n", (long)time(NULL), evt, res, port);
    fclose(f);
}

void OffStateReadEx(char *evt, int evtlen, int *res, int *port) {
    *res = 0; *port = 0;
    if (evt && evtlen > 0) evt[0] = 0;
    FILE *f = fopen(OFF_STATE, "r");
    if (!f) return;
    char line[256], e[64]; long t = 0; int r = 0, p = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%ld %63s %d %d", &t, e, &r, &p) == 4) {
            if (evt && evtlen > 0) { strncpy(evt, e, evtlen - 1); evt[evtlen - 1] = 0; }
            *res = r; *port = p;
        }
    }
    fclose(f);
}

// ---------------- key 捕获 --------------
void OffKeyCapture(const void *plain, size_t len, int pad) {
    if (!plain || len == 0 || len > 32) return;
    // 原版日志：R captured …(pad=%d)
    OffLog(@"[off] R captured %02x%02x%02x%02x..%02x%02x%02x%02x (pad=%d)",
           ((const unsigned char *)plain)[0], ((const unsigned char *)plain)[1],
           ((const unsigned char *)plain)[2], ((const unsigned char *)plain)[3],
           ((const unsigned char *)plain)[len - 4], ((const unsigned char *)plain)[len - 3],
           ((const unsigned char *)plain)[len - 2], ((const unsigned char *)plain)[len - 1],
           pad);
    memcpy(o_key, plain, len);
    o_keylen = (int)len;
    o_keypad = pad;
    o_keyok = 1;

    OffLog(@"[off] key recovered (R=0x%02x x%d, key=%02x%02x%02x%02x)",
           o_key[0], o_keylen, o_key[0], o_key[1], o_key[2], o_key[3]);

    FILE *f = fopen(OFF_KEYPATH, "w");
    if (f) {
        for (int i = 0; i < o_keylen; i++) fprintf(f, "%02x", o_key[i]);
        fprintf(f, "\n");
        fclose(f);
    }
}

static void OffKeyRestore(void) {
    if (o_keyok) return;
    FILE *f = fopen(OFF_KEYPATH, "r");
    if (!f) return;
    char hex[80] = {0};
    if (fgets(hex, sizeof(hex), f)) {
        int n = 0;
        for (int i = 0; hex[i] && hex[i + 1] && n < 32; i += 2) {
            int hi = hex[i], lo = hex[i + 1];
            hi = (hi >= 'a') ? hi - 'a' + 10 : (hi >= 'A') ? hi - 'A' + 10 : hi - '0';
            lo = (lo >= 'a') ? lo - 'a' + 10 : (lo >= 'A') ? lo - 'A' + 10 : lo - '0';
            o_key[n++] = (unsigned char)((hi << 4) | lo);
        }
        if (n == 16 || n == 24 || n == 32) { o_keylen = n; o_keyok = 1; }
    }
    fclose(f);
}

// ---------------- 应答机 ----------------
typedef struct { int fd; int port; int pkt; } OffConn;

static int OffAES(int encrypt, const unsigned char *in, size_t inlen, unsigned char *out, size_t outcap) {
    if (!o_keyok) return -1;
    size_t moved = 0;
    CCCryptorStatus st = CCCrypt(encrypt ? kCCEncrypt : kCCDecrypt,
                                 kCCAlgorithmAES, 0,
                                 o_key, (size_t)o_keylen, NULL,
                                 in, inlen, out, outcap, &moved);
    return (st == kCCSuccess) ? (int)moved : -1;
}

// 16 字节：直接放行；262 -> 38；其余 -> 80（hex 160）
static void *OffWorker(void *arg) {
    OffLog(@"[off] worker enter");
    OffConn *c = (OffConn *)arg;
    unsigned char rx[1024];
    size_t accn = 0;
    OffKeyRestore();

    time_t last = time(NULL);
    while (1) {
        ssize_t n = recv(c->fd, rx + accn, sizeof(rx) - accn, 0);
        if (n <= 0) {
            if (errno == EAGAIN || errno == EINTR) {
                if (time(NULL) - last > 30) {
                    OffLog(@"[off] stub idle %ds -> close (want=%d accn=%zu pkts=%d)",
                           (int)(time(NULL) - last), 80, accn, c->pkt);
                    break;
                }
                usleep(10000);
                continue;
            }
            break;
        }
        accn += (size_t)n;
        last = time(NULL);

        if (accn < 16) continue;

        unsigned char out[256];
        int outlen = 0;

        if (accn == 16) {
            OffLog(@"[off] #%d 16 = accepted, up chain fully bypassed", c->pkt);
            memcpy(out, rx, 16);
            outlen = 16;
        } else if (accn >= 262) {
            unsigned char dec[256];
            int dl = OffAES(0, rx, 262, dec, sizeof(dec));
            if (dl < 0) { memset(dec, 0, 38); dl = 0; }
            OffLog(@"[off] #%d 262 -> 38 (M=%02x%02x%02x%02x..)", c->pkt, dec[0], dec[1], dec[2], dec[3]);
            unsigned char rep[38];
            memset(rep, 0, sizeof(rep));
            memcpy(rep, dec, 6);
            rep[36] = 0x80; rep[37] = 0x01;
            int el = OffAES(1, rep, sizeof(rep), out, sizeof(out));
            if (el < 0) { memcpy(out, rep, sizeof(rep)); el = sizeof(rep); }
            outlen = el;
        } else {
            if (!o_keyok) OffLog(@"[off] !! no key at all, reply will not decrypt");
            unsigned char rep[80];
            OffAES(0, rx, 16, rep, sizeof(rep));           // 尽力解一层，取命令字
            unsigned char cmd = rep[0];
            memset(rep, 0, sizeof(rep));
            rep[0] = cmd; rep[1] = 0x00; rep[78] = 0x5a; rep[79] = 0xa5;
            OffLog(@"[off] #%d %zu -> 80 (q ok)", c->pkt, accn);
            int el = OffAES(1, rep, sizeof(rep), out, sizeof(out));
            if (el < 0) { memcpy(out, rep, sizeof(rep)); el = sizeof(rep); }
            outlen = el;
            OffLog(@"[off] RESP80 hex len=%d (want 160)", outlen * 2);
        }

        if (send(c->fd, out, (size_t)outlen, 0) < 0) break;
        c->pkt++;
        accn = 0;
    }

    close(c->fd);
    free(c);
    return NULL;
}

// 接管 fd：socketpair + dup2，返回 0 表示已接管
int OffStubTake(int fd, int port) {
    OffConfLoad();
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        OffLog(@"[off] socketpair fail errno=%d", errno);
        return -1;
    }
    if (dup2(sv[0], fd) < 0) {
        OffLog(@"[off] dup2 fail errno=%d", errno);
        close(sv[0]); close(sv[1]);
        return -1;
    }
    close(sv[0]);

    OffConn *c = (OffConn *)calloc(1, sizeof(OffConn));
    c->fd = sv[1]; c->port = port; c->pkt = 0;

    pthread_t th;
    OffLog(@"[off] spawn worker");
    int rc = pthread_create(&th, NULL, OffWorker, c);
    OffLog(@"[off] worker rc=%d", rc);
    if (rc != 0) {
        OffLog(@"[off] pthread_create fail rc=%d", rc);
        free(c); close(sv[1]);
        return 0;   // fd 已换成 socketpair，对方仍是“已连接”，这里返回成功避免上链重连
    }
    pthread_detach(th);

    OffLog(@"[off] connect %s:%d intercepted -> in-proc stub", OFF_U1, port);
    OffStateWrite("stub", 1, port);
    return 0;
}

// ---------------- SecKeyEncrypt 捕获 --------------
typedef int (*fn_seckeyencrypt)(void *, int, const void *, size_t, void *, size_t *);

static fn_seckeyencrypt o_seckeyencrypt = NULL;

static int h_seckeyencrypt_(void *key, int padding, const void *plain, size_t plainLen, void *out, size_t *outLen) {
    OffConfLoad();
    if (!o_seckeyencrypt)
        o_seckeyencrypt = (fn_seckeyencrypt)dlsym(RTLD_DEFAULT, "SecKeyEncrypt");
    if (plain && plainLen > 0 && plainLen <= 32 && !o_keyok)
        OffKeyCapture(plain, plainLen, padding);
    if (o_seckeyencrypt)
        return o_seckeyencrypt(key, padding, plain, plainLen, out, outLen);
    return -1;
}

void OffInstallSeckeyHook(void) {
    if (!getenv("DO_SECKEY")) { OffLog(@"[off] seckey skipped"); return; }
    static int done = 0;
    if (done) return;
    done = 1;
    struct rebinding rb = { "SecKeyEncrypt", (void *)h_seckeyencrypt_, (void **)&o_seckeyencrypt };
    int rc = 0;
    { void *tp0 = getenv("BS_DO_HOOK") ? dlsym(RTLD_DEFAULT, "SecKeyEncrypt") : NULL;
      if (tp0) { rc = BSHook(tp0, (void *)h_seckeyencrypt_, (void **)&o_seckeyencrypt);
                 OffLog(@"[off] seckey hook @%p rc=%d", tp0, rc); }
      else { rc = -1; OffLog(@"[off] seckey hook: symbol not found"); } }
    OffLog(@"[off] seckey hook rc=%d installed=%d", rc, o_seckeyencrypt ? 1 : 0);
}

// ---------------- 初始化 --------------
__attribute__((constructor))
static void BSOffInit(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
    @autoreleasepool {
    OffLog(@"[init] A conf begin");
        OffConfLoad();
    OffLog(@"[init] B conf done");
        OffInstallSeckeyHook();
    OffLog(@"[init] C seckey begin");
    OffLog(@"[init] D seckey done");
        OffLog(@"[off] layer installed offstall=%d blockvps=%d egress=%d stat=%s:%d",
               o_offstall, o_blockvps, o_egress, o_statip[0] ? o_statip : "(empty)", o_statport);
    }
    });
}