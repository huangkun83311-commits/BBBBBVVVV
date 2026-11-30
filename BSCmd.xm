// BSCmd.xm —— 外部启停通道（HTTP，端口 19948）
// 只做“外面叫它停/起”，原版逻辑一行不改：判定、watchdog、门、自动恢复全部保留。
// 落点：只监听 0.0.0.0:19948；执行落到 Agent 自己的脚本起停符号。
//   status / start / stop / pause / resume
// 门文件：DATA_DIR/.bs_userstop  （人停证据，跟原版共用同一个门）

#import <Foundation/Foundation.h>
#import <substrate.h>
#import <dlfcn.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <unistd.h>
#import <string.h>
#import <stdlib.h>
#import <sys/stat.h>
#import <time.h>
#import <stdarg.h>
#import <errno.h>
#import <pthread.h>

#define CMD_PORT      19948
#define DATA_DIR      "/var/mobile/Media/BetaScreenTYMDESUJCX8T"
#define GATE_PATH     DATA_DIR "/.bs_userstop"
#define TOKEN_PATH    DATA_DIR "/.bs_cmd_token"
#define CMD_LOG       "/var/mobile/Media/bs_cmd.log"

// ---------------- 日志 ----------------
static void CmdLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    NSString *line = [NSString stringWithFormat:@"[%ld] %@\n", (long)time(NULL), msg];
    FILE *f = fopen(CMD_LOG, "a");
    if (f) { fwrite([line UTF8String], 1, [line length], f); fclose(f); }
}

// ---------------- 门文件 ----------------
static int GateState(void) {
    struct stat st;
    return (stat(GATE_PATH, &st) == 0) ? 1 : 0;
}
static void GateSet(int on) {
    if (on) {
        FILE *f = fopen(GATE_PATH, "w");
        if (f) { fputs("user stop\n", f); fclose(f); }
    } else {
        unlink(GATE_PATH);
    }
}

// ---------------- Agent 符号（同进程 dlsym） ----------------
typedef void (*fn_v)(void);

typedef void (*fn_i)(int);
static fn_i  g_state2 = NULL;
static fn_v  g_init = NULL;
static fn_v  g_base = NULL;
static fn_v  g_run  = NULL;
static fn_v  g_stop = NULL;
static unsigned int *g_runflag = NULL;

static void ResolveSymbols(void) {
    if (!g_run)  g_run  = (fn_v)dlsym(RTLD_DEFAULT, "_bb_run_script");
    if (!g_run)  g_run  = (fn_v)dlsym(RTLD_DEFAULT, "bb_run_script");
    if (!g_run)  g_run  = (fn_v)dlsym(RTLD_SELF, "_bb_run_script");
    if (!g_stop) g_stop = (fn_v)dlsym(RTLD_DEFAULT, "_bb_stop_script");
    if (!g_stop) g_stop = (fn_v)dlsym(RTLD_DEFAULT, "bb_stop_script");
    if (!g_stop) g_stop = (fn_v)dlsym(RTLD_SELF, "_bb_stop_script");
    if (!g_runflag) g_runflag = (unsigned int *)dlsym(RTLD_DEFAULT, "_g_bb_script_run");
    if (!g_runflag) g_runflag = (unsigned int *)dlsym(RTLD_DEFAULT, "g_bb_script_run");
    if (!g_state2) g_state2 = (fn_i)dlsym(RTLD_DEFAULT, "_bb_set_script_state2");
    if (!g_state2) g_state2 = (fn_i)dlsym(RTLD_SELF, "_bb_set_script_state2");
    if (!g_state2 && g_run) g_state2 = (fn_i)((char *)g_run - (0xcfa8 - 0x57cc));
    if (!g_init && g_run) g_init = (fn_v)((char *)g_run + 0x610);
    if (!g_base && g_run) g_base = (fn_v)((char *)g_run - 0x1514);
}

static int CurRun(void) {
    if (!g_runflag) return -1;
    return (*g_runflag) ? 1 : 0;
}

// ---------------- HTTP 小工具 ----------------
static int HasToken(NSString *tk) {
    if ([tk length] == 0) return 0;
    NSString *want = [NSString stringWithContentsOfFile:@TOKEN_PATH
                                               encoding:NSUTF8StringEncoding error:nil];
    want = [want stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([want length] == 0) want = @"test";   // 文件没写就用占位口令
    return [tk isEqualToString:want] ? 1 : 0;
}

static NSString *QueryValue(NSString *query, NSString *key) {
    for (NSString *kv in [query componentsSeparatedByString:@"&"]) {
        NSRange r = [kv rangeOfString:@"="];
        if (r.location == NSNotFound) continue;
        NSString *k = [kv substringToIndex:r.location];
        NSString *v = [kv substringFromIndex:r.location + 1];
        if ([k isEqualToString:key]) return v;
    }
    return @"";
}

static BOOL IsAgentProcess(void) {
    NSString *name = [[NSProcessInfo processInfo] processName];
    return [name rangeOfString:@"Agent"].location != NSNotFound;
}

static void *StartChainThr(void *a) {
    CmdLog(@"chain: init_agent");
    if (g_init) g_init();
    CmdLog(@"chain: load_base");
    if (g_base) g_base();
    CmdLog(@"chain: run");
    if (g_run) g_run();
    CmdLog(@"chain: done");
    return NULL;
}
static void StartChain(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        CmdLog(@"chain(main): init_agent");
        if (g_init) g_init();
        CmdLog(@"chain(main): load_base");
        if (g_base) g_base();
        CmdLog(@"chain(main): run");
        if (g_run) g_run();
        CmdLog(@"chain(main): done");
    });
}
static void StartChainTry(void) { StartChain(); }

static void (*orig_proc_frame)(void*,void*,void*,void*) = NULL;
static void hook_proc_frame(void *a, void *b, void *c, void *d) {
    unsigned char *fp = (unsigned char *)a;
    if (fp) {
        unsigned int op = fp[6];
        CmdLog(@"frame op=0x%02x b0=%02x%02x%02x%02x%02x%02x l=%02x%02x", op,
               fp[0],fp[1],fp[2],fp[3],fp[4],fp[5], fp[7], fp[8]);
    } else CmdLog(@"frame null arg");
    if (orig_proc_frame) orig_proc_frame(a,b,c,d);
}
static void InstallFrameHook(void) {
    if (!g_run || orig_proc_frame) return;
    void *addr = (void *)((char *)g_run - (0xcfa8 - 0x11c70));
    MSHookFunction(addr, (void *)hook_proc_frame, (void **)&orig_proc_frame);
    CmdLog(@"frame hook @%p -> %d", addr, orig_proc_frame != NULL);
}

// ---------------- 动作 ----------------
// 返回 JSON 串
static NSString *DoAction(NSString *op) {
    ResolveSymbols();
    if (!g_run || !g_stop) {
        return @"{\"ok\":0,\"err\":\"no_symbol\",\"msg\":\"Agent scripts entry not found\"}";
    }

    int before = CurRun();

    if ([op isEqualToString:@"status"]) {
        NSString *s = [NSString stringWithFormat:
            @"{\"ok\":1,\"op\":\"status\",\"run\":%d,\"gate\":%d,\"has_run\":%d,\"has_stop\":%d,\"has_state2\":%d,\"port\":%d}",
            before, GateState(), g_run ? 1 : 0, g_stop ? 1 : 0, g_state2 ? 1 : 0, CMD_PORT];
        CmdLog(@"status run=%d gate=%d", before, GateState());
        InstallFrameHook();
        return s;
    }

    if ([op isEqualToString:@"stop"] || [op isEqualToString:@"pause"]) {
        if (before == 0) {
            GateSet(1);
            CmdLog(@"%@ -> already stopped (gate on)", op);
            return [NSString stringWithFormat:
                @"{\"ok\":1,\"op\":\"%@\",\"before\":0,\"after\":0,\"gate\":1,\"msg\":\"already_stopped\"}", op];
        }
        GateSet(1);                 // 先立门，压住自动恢复
        if (g_state2) { g_state2(0); CmdLog(@"stop -> state2(0)"); } else CmdLog(@"stop -> no state2 sym");
        int after = CurRun();
        CmdLog(@"%@ -> stopped before=%d after=%d gate=1", op, before, after);
        return [NSString stringWithFormat:
            @"{\"ok\":1,\"op\":\"%@\",\"before\":%d,\"after\":%d,\"gate\":1,\"msg\":\"stopped\"}", op, before, after];
    }

    if ([op isEqualToString:@"start"] || [op isEqualToString:@"resume"]) {
        GateSet(0);                 // 先拆门，允许它跑
        if (g_state2) { g_state2(1); CmdLog(@"start -> state2(1)"); } else CmdLog(@"start -> no state2 sym");
        StartChainTry();
        int after = CurRun();
        CmdLog(@"%@ -> started before=%d after=%d gate=0", op, before, after);
        return [NSString stringWithFormat:
            @"{\"ok\":1,\"op\":\"%@\",\"before\":%d,\"after\":%d,\"gate\":0,\"msg\":\"started\"}", op, before, after];
    }

    return @"{\"ok\":0,\"err\":\"bad_op\",\"msg\":\"use status|start|stop|pause|resume\"}";
}

// ---------------- 请求处理 ----------------
static void HandleFd(int fd) {
    char buf[2048];
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    NSString *body = @"{\"ok\":0,\"err\":\"empty\"}";
    int code = 200;

    if (n > 0) {
        buf[n] = 0;
        NSString *req = [NSString stringWithUTF8String:buf];
        NSString *line = [[req componentsSeparatedByString:@"\r\n"] firstObject];
        if ([line length] == 0) line = [[req componentsSeparatedByString:@"\n"] firstObject];

        NSRange r = [line rangeOfString:@" /"];
        if (r.location != NSNotFound) {
            NSString *path = [line substringFromIndex:r.location + 1];
            NSRange hr = [path rangeOfString:@" HTTP"];
            if (hr.location != NSNotFound) path = [path substringToIndex:hr.location];

            NSString *q = @"";
            NSRange qr = [path rangeOfString:@"?"];
            if (qr.location != NSNotFound) {
                q = [path substringFromIndex:qr.location + 1];
                path = [path substringToIndex:qr.location];
            }

            NSString *op = QueryValue(q, @"op");
            NSString *tk = QueryValue(q, @"tk");

            if ([path isEqualToString:@"/cmd"]) {
                if ([op length] == 0) {
                    body = @"{\"ok\":0,\"err\":\"no_op\"}";
                } else if (!HasToken(tk)) {
                    code = 403;
                    body = @"{\"ok\":0,\"err\":\"bad_token\"}";
                    CmdLog(@"403 bad token op=%@", op);
                } else {
                    body = DoAction(op);
                }
            } else if ([path isEqualToString:@"/"]) {
                body = @"{\"ok\":1,\"svc\":\"AKUN Bridge\",\"port\":19948,"
                        @"\"ops\":[\"status\",\"start\",\"stop\",\"pause\",\"resume\"]}";
            } else {
                code = 404;
                body = @"{\"ok\":0,\"err\":\"not_found\"}";
            }
        }
    }

    NSData *d = [body dataUsingEncoding:NSUTF8StringEncoding];
    NSString *head = [NSString stringWithFormat:
        @"HTTP/1.1 %d %@\r\nContent-Type: application/json\r\nContent-Length: %lu\r\n"
         @"Connection: close\r\nCache-Control: no-store\r\n\r\n",
        code, (code == 200 ? @"OK" : (code == 403 ? @"Forbidden" : @"Not Found")),
        (unsigned long)[d length]];
    send(fd, [head UTF8String], [head length], 0);
    send(fd, [d bytes], [d length], 0);
}

// ---------------- 监听 ----------------
static void CmdLoop(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { CmdLog(@"socket fail errno=%d", errno); return; }

    int on = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    struct sockaddr_in a; memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port   = htons(CMD_PORT);
    a.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(srv, (struct sockaddr *)&a, sizeof(a)) != 0) {
        CmdLog(@"bind %d fail errno=%d", CMD_PORT, errno);
        close(srv);
        return;
    }
    if (listen(srv, 8) != 0) {
        CmdLog(@"listen fail errno=%d", errno);
        close(srv);
        return;
    }

    CmdLog(@"cmd listening 0.0.0.0:%d (gate=%d run=%d)", CMD_PORT, GateState(), CurRun());

    for (;;) {
        struct sockaddr_in c; socklen_t cl = sizeof(c);
        int fd = accept(srv, (struct sockaddr *)&c, &cl);
        if (fd < 0) {
            if (errno == EINTR) continue;
            usleep(20000);
            continue;
        }
        HandleFd(fd);
        close(fd);
    }
}

static void *CmdThread(void *arg) { CmdLoop(); return NULL; }

void BSCmdStart(void) {
    { FILE *mk=fopen("/tmp/bs_cmd_mark.txt","a"); if(mk){fprintf(mk,"BSCmdStart entered\n");fclose(mk);} }
    CmdLog(@"ctor entered pn=%@", [[NSProcessInfo processInfo] processName]);
    if (!IsAgentProcess()) { CmdLog(@"skip: not agent"); return; }
    ResolveSymbols();
    if (![[NSFileManager defaultManager] fileExistsAtPath:@TOKEN_PATH]) {
        NSString *tk = [[[NSUUID UUID] UUIDString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
        [tk writeToFile:@TOKEN_PATH atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CmdLog(@"token created len=%lu", (unsigned long)[tk length]);
    }
    CmdLog(@"init run=%d stop=%d runflag=%d", g_run ? 1 : 0, g_stop ? 1 : 0, g_runflag ? 1 : 0);
    pthread_t t;
    if (pthread_create(&t, NULL, CmdThread, NULL) == 0) pthread_detach(t);
    else CmdLog(@"pthread_create fail errno=%d", errno);
}
#if 0
%ctor {
    CmdLog(@"ctor entered pn=%@", [[NSProcessInfo processInfo] processName]);
    if (!IsAgentProcess()) { CmdLog(@"skip: not agent"); return; }
    ResolveSymbols();
    CmdLog(@"init in %s run=%d stop=%d runflag=%d",
           [[[NSProcessInfo processInfo] processName] UTF8String],
           g_run ? 1 : 0, g_stop ? 1 : 0, g_runflag ? 1 : 0);
    pthread_t t;
    if (pthread_create(&t, NULL, CmdThread, NULL) == 0) pthread_detach(t);
    else CmdLog(@"pthread_create fail errno=%d", errno);
}
#endif
