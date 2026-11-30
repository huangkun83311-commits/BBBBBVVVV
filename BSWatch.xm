// BSWatch.xm —— 条件与守护层（1:1 行为版）
// 覆盖：killswitch / cardwatch / verwatch / watchdog / 门与自动恢复压制
// 原则：只“读状态 + 触发原版同款停”，不新增任何对外动作；中控链路不动。

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <time.h>
#import <sys/time.h>
#import <stdarg.h>
#import <pthread.h>

#define W_CONF      "/var/mobile/Media/bs_pull.conf"
#define W_CONF2     "/var/mobile/Media/BetaScreenTYMDESUJCX8T/bs_pull.conf"
#define W_DIR       "/var/mobile/Media/BetaScreenTYMDESUJCX8T"
#define W_GATE      W_DIR "/.bs_userstop"
#define W_PRJGUARD  W_DIR "/.bs_prj_guard"
#define W_LOG       "/var/mobile/Media/bs_unlock.log"

static char w_host[64];
static int  w_port    = 0;
static int  w_tick    = 60;
static char w_prj[16];
static char w_key[80];
static int  w_hbmiss  = 3;
static int  w_cardcheck = 1;
static int  w_cardtick  = 300;
static int  w_autoreload = 1;
static int  w_crashresume = 1;
static int  w_ready = 0;

typedef void (*fn_v)(void);
static fn_v  w_run  = NULL;
static fn_v  w_stop = NULL;
static unsigned int *w_runflag = NULL;

static void WLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *body = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    struct timeval tv; gettimeofday(&tv, NULL);
    NSString *line = [NSString stringWithFormat:@"[%ld.%03d] [wd] %@\n",
                      (long)tv.tv_sec, (int)(tv.tv_usec / 1000), body];
    FILE *f = fopen(W_LOG, "a");
    if (f) { fwrite([line UTF8String], 1, [line length], f); fclose(f); }
}

static void WConf(void) {
    if (w_ready) return;
    strcpy(w_host, ""); strcpy(w_prj, "sjz"); strcpy(w_key, "");
    FILE *f = NULL;
    for (int pass = 0; pass < 2 && !(f = fopen(pass ? W_CONF : W_CONF2, "r")); pass++) {}
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            char *eq = strchr(line, '=');
            if (!eq) continue;
            *eq = 0;
            char *k = line, *v = eq + 1;
            while (*k == ' ' || *k == '\t') k++;
            while (*v == ' ' || *v == '\t') v++;
            char *nl = strpbrk(v, "\r\n"); if (nl) *nl = 0;
            if      (!strcmp(k, "host"))      strncpy(w_host, v, sizeof(w_host) - 1);
            else if (!strcmp(k, "port"))      w_port = atoi(v);
            else if (!strcmp(k, "tick"))      w_tick = atoi(v);
            else if (!strcmp(k, "prj"))       strncpy(w_prj, v, sizeof(w_prj) - 1);
            else if (!strcmp(k, "key") && w_key[0] == 0) strncpy(w_key, v, sizeof(w_key) - 1);
            else if (!strcmp(k, "cardkey") && w_key[0] == 0) strncpy(w_key, v, sizeof(w_key) - 1);
            else if (!strcmp(k, "hbmiss"))    w_hbmiss = atoi(v);
            else if (!strcmp(k, "cardcheck")) w_cardcheck = atoi(v);
            else if (!strcmp(k, "cardtick"))  w_cardtick = atoi(v);
            else if (!strcmp(k, "autoreload")) w_autoreload = atoi(v);
            else if (!strcmp(k, "crashresume")) w_crashresume = atoi(v);
        }
        fclose(f);
    }
    if (w_tick <= 0) w_tick = 60;
    if (w_cardtick <= 0) w_cardtick = 300;
    w_ready = 1;
    WLog(@"condition layer armed host=%s:%d prj=%s tick=%d cardcheck=%d cardtick=%d hbmiss=%d ar=%d cr=%d",
         w_host[0] ? w_host : "(empty)", w_port, w_prj, w_tick, w_cardcheck, w_cardtick, w_hbmiss,
         w_autoreload, w_crashresume);
}

static void WResolve(void) {
    if (!w_run)     w_run     = (fn_v)dlsym(RTLD_DEFAULT, "_bb_run_script");
    if (!w_run)     w_run     = (fn_v)dlsym(RTLD_DEFAULT, "bb_run_script");
    if (!w_run)     w_run     = (fn_v)dlsym(RTLD_SELF, "_bb_run_script");
    if (!w_stop)    w_stop    = (fn_v)dlsym(RTLD_DEFAULT, "_bb_stop_script");
    if (!w_stop)    w_stop    = (fn_v)dlsym(RTLD_DEFAULT, "bb_stop_script");
    if (!w_stop)    w_stop    = (fn_v)dlsym(RTLD_SELF, "_bb_stop_script");
    if (!w_runflag) w_runflag = (unsigned int *)dlsym(RTLD_DEFAULT, "_g_bb_script_run");
    if (!w_runflag) w_runflag = (unsigned int *)dlsym(RTLD_SELF, "_g_bb_script_run");
    if (!w_runflag) w_runflag = (unsigned int *)dlsym(RTLD_DEFAULT, "g_bb_script_run");
}

static int WRun(void) { WResolve(); return w_runflag ? ((*w_runflag) ? 1 : 0) : -1; }

static int WGate(void) { return access(W_GATE, F_OK) == 0 ? 1 : 0; }
static void WGateSet(int on) {
    if (on) {
        FILE *f = fopen(W_GATE, "w");
        if (f) { fputs("center/user stop\n", f); fclose(f); }
    } else {
        unlink(W_GATE);
    }
}

// ---------------- killswitch ----------------
void WKill(NSString *reason) {
    WConf(); WResolve();
    int before = WRun();
    if (before == 1 && w_stop) w_stop();
    WGateSet(1);
    WLog(@"[kill] TRIGGERED (%@) miss=%d -> stop script (before=%d after=%d)",
         reason, w_hbmiss, before, WRun());

    // 门落盘：重启后 [ar] 不应把它拉起来
    FILE *f = fopen(W_PRJGUARD, "a");
    if (f) { fprintf(f, "%ld %s\n", (long)time(NULL), [reason UTF8String]); fclose(f); }
}

// ---------------- HTTP 小请求 ----------------
static NSString *WHttpGet(NSString *url, NSTimeInterval tmo) {
    NSURL *u = [NSURL URLWithString:url];
    if (!u) return nil;
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:u];
    r.timeoutInterval = tmo;
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    NSURLSession *s = [NSURLSession sessionWithConfiguration:cfg];
    __block NSString *out = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[s dataTaskWithRequest:r completionHandler:^(NSData *d, NSURLResponse *resp, NSError *e) {
        if (d) out = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(tmo * NSEC_PER_SEC)));
    [s invalidateAndCancel];
    return out;
}

// ---------------- 条件监视 ----------------
static void *WCardWatch(void *arg) {
    WConf();
    int miss = 0;
    while (1) {
        sleep(w_cardtick > 0 ? w_cardtick : 300);
        @autoreleasepool {
            if (!w_cardcheck) continue;
            if (!w_host[0] || w_port <= 0) continue;
            NSString *url = [NSString stringWithFormat:@"http://%s:%d/key?prj=%s&ver=020909&key=%s",
                             w_host, w_port, w_prj, w_key];
            NSString *body = WHttpGet(url, 8);
            if (!body) continue;
            NSString *low = [body lowercaseString];
            if ([low containsString:@"\"v\":\"no\""] || [low containsString:@"blocked"] || [low containsString:@"deny"]) {
                WLog(@"[k] Q-BLOCKED (body=%.64s) -> stop + gate", [body UTF8String]);
                WKill(@"Q-BLOCKED");
                continue;
            }
            miss = 0;
        }
    }
    return NULL;
}

// ---------------- 看门狗（压住自动恢复） ----------------
static void *WWatchdog(void *arg) {
    WConf(); WResolve();
    int last = -1;
    int stale = 0;
    while (1) {
        sleep(w_tick);
        @autoreleasepool {
            int cur = WRun();
            int gate = WGate();

            if (gate && cur == 1 && w_stop) {
                // 门开着却还在跑 -> 被自动恢复拉起来了，按原版口径再停一次
                stale++;
                WLog(@"[wd] stale state=%p run=%u rs=%d -> request STOP (gate on, stale=%d)",
                     w_runflag, (unsigned)cur, gate, stale);
                w_stop();
                continue;
            }
            if (cur != last) {
                WLog(@"[state] run %d -> %d (gate=%d)", last, cur, gate);
                last = cur;
            }
            stale = 0;
        }
    }
    return NULL;
}

// ---------------- 版本监视 ----------------
static void *WVerWatch(void *arg) {
    WConf();
    NSString *lastVer = nil;
    while (1) {
        sleep(w_tick > 0 ? w_tick : 60);
        @autoreleasepool {
            if (!w_host[0] || w_port <= 0) continue;
            NSString *url = [NSString stringWithFormat:@"http://%s:%d/ver?prj=%s&key=%s&relay=1",
                             w_host, w_port, w_prj, w_key];
            NSString *body = WHttpGet(url, 8);
            if (!body) continue;
            NSString *v = body;
            NSRange r = [body rangeOfString:@"\"ver\""];
            if (r.location != NSNotFound) {
                NSRange c = [body rangeOfString:@":" options:0 range:NSMakeRange(r.location, [body length] - r.location)];
                if (c.location != NSNotFound) {
                    NSRange q1 = [body rangeOfString:@"\"" options:0 range:NSMakeRange(c.location, [body length] - c.location)];
                    if (q1.location != NSNotFound) {
                        NSRange q2 = [body rangeOfString:@"\"" options:0 range:NSMakeRange(q1.location + 1, [body length] - q1.location - 1)];
                        if (q2.location != NSNotFound)
                            v = [body substringWithRange:NSMakeRange(q1.location + 1, q2.location - q1.location - 1)];
                    }
                }
            }
            if (lastVer && ![v isEqualToString:lastVer])
                WLog(@"[ver] changed %@ -> %@ -> request resync", lastVer, v);
            lastVer = v;
        }
    }
    return NULL;
}

static void WThread(void *(*fn)(void *)) {
    pthread_t t;
    if (pthread_create(&t, NULL, fn, NULL) == 0) pthread_detach(t);
    else WLog(@"pthread_create fail errno=%d", errno);
}

__attribute__((constructor))
static void BSWatchInit(void) {
    @autoreleasepool {
        if ([[[NSProcessInfo processInfo] processName] rangeOfString:@"Agent"].location == NSNotFound) return;
        WConf(); WResolve();
        // 启动时若门开着而脚本在跑，直接压一次（重启后被 [crashresume] 拉回的情况）
        if (WGate() && WRun() == 1 && w_stop) {
            WLog(@"[ar] gate on but run=1 at boot -> disarm auto-resume, stop once");
            w_stop();
        }
        WLog(@"[dn] watchdog starting (base=%p state@%p run@%p gate=%d run=%d)",
             &w_ready, w_runflag, w_runflag, WGate(), WRun());
        WThread(WWatchdog);
        WThread(WCardWatch);
        WThread(WVerWatch);
    }
}
