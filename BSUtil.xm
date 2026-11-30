// BSUtil.xm —— 基础工具层（日志/文件/md5/json/http）
// 与原版同名行为：双日志（unlock + evt）、按大小轮转、%ld.%03ld 前缀。

#import <Foundation/Foundation.h>
#import <string.h>
#import <stdlib.h>
#import <unistd.h>
#import <time.h>
#import <sys/time.h>
#import <stdarg.h>
#import <sys/stat.h>
#import <CommonCrypto/CommonDigest.h>

#define U_LOG   "/var/mobile/Media/bs_unlock.log"
#define U_EVT   "/var/mobile/Media/bs_evt.log"
#define U_MAX   (4 * 1024 * 1024)

static void UAppend(const char *path, const char *buf, size_t len) {
    FILE *f = fopen(path, "a");
    if (!f) return;
    fwrite(buf, 1, len, f);
    fclose(f);
}

static long USize(const char *path) {
    struct stat st;
    return (stat(path, &st) == 0) ? (long)st.st_size : 0;
}

// 轮转：超过阈值 -> path.tmp
void BULogRotate(const char *path) {
    long sz = USize(path);
    if (sz <= U_MAX) return;
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    unlink(tmp);
    rename(path, tmp);
    char line[256];
    snprintf(line, sizeof(line), "[log] rotated %s (%ld -> ~%ld B)\n", path, sz, USize(tmp));
    UAppend(U_LOG, line, strlen(line));
}

// 一行原始输出：[%ld.%03ld] %s
void BURawLine(const char *path, const char *msg) {
    struct timeval tv; gettimeofday(&tv, NULL);
    char line[2048];
    snprintf(line, sizeof(line), "[%ld.%03ld] %s\n", (long)tv.tv_sec, (int)(tv.tv_usec / 1000), msg);
    UAppend(path, line, strlen(line));
}

void BULog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *body = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    BULogRotate(U_LOG);
    BURawLine(U_LOG, [body UTF8String]);
    NSLog(@"[bs] %@", body);
}

void BUEvt(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *body = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    BULogRotate(U_EVT);
    BURawLine(U_EVT, [body UTF8String]);
}

NSString *BUReadFile(NSString *path) {
    return [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
}

int BUWriteFileAtomic(NSString *path, NSData *data) {
    if (!path) return -1;
    NSString *tmp = [path stringByAppendingString:@".new"];
    if (![data writeToFile:tmp atomically:YES]) return -1;
    [[NSFileManager defaultManager] removeItemAtPath:path error:nil];
    return rename([tmp UTF8String], [path UTF8String]) == 0 ? 0 : -1;
}

// ---------------- md5 ----------------
NSString *BUMd5Buf(NSData *data) {
    unsigned char d[CC_MD5_DIGEST_LENGTH];
    CC_MD5([data bytes], (CC_LONG)[data length], d);
    NSMutableString *s = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [s appendFormat:@"%02x", d[i]];
    return s;
}

NSString *BUMd5File(NSString *path) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    return d ? BUMd5Buf(d) : nil;
}

// ---------------- json ----------------
// 极简取值：找 "key" 后面的第一个字符串值
NSString *BUJsonPickStr(NSString *json, NSString *key) {
    if (!json || !key) return nil;
    NSString *pat = [NSString stringWithFormat:@"\"%@\"", key];
    NSRange r = [json rangeOfString:pat];
    if (r.location == NSNotFound) return nil;
    NSRange c = [json rangeOfString:@":" options:0 range:NSMakeRange(r.location + r.length, [json length] - r.location - r.length)];
    if (c.location == NSNotFound) return nil;
    NSRange q1 = [json rangeOfString:@"\"" options:0 range:NSMakeRange(c.location, [json length] - c.location)];
    if (q1.location == NSNotFound) return nil;
    NSRange q2 = [json rangeOfString:@"\"" options:0 range:NSMakeRange(q1.location + 1, [json length] - q1.location - 1)];
    if (q2.location == NSNotFound) return nil;
    return [json substringWithRange:NSMakeRange(q1.location + 1, q2.location - q1.location - 1)];
}

NSString *BUJsonStr(NSDictionary *dict) {
    if (!dict) return @"{}";
    NSData *d = [NSJSONSerialization dataWithJSONObject:dict options:0 error:nil];
    return d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : @"{}";
}

// ---------------- http ----------------
static NSString *UHttp(NSString *url, NSString *postBody, NSTimeInterval tmo) {
    NSURL *u = [NSURL URLWithString:url];
    if (!u) return nil;
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:u];
    r.timeoutInterval = tmo;
    if (postBody) {
        [r setHTTPMethod:@"POST"];
        [r setValue:@"application/x-www-form-urlencoded" forHTTPHeaderField:@"Content-Type"];
        [r setHTTPBody:[postBody dataUsingEncoding:NSUTF8StringEncoding]];
    }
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

NSString *BUHttpGetEx(NSString *url, NSTimeInterval tmo)        { return UHttp(url, nil, tmo); }
NSString *BUHttpPostKey(NSString *url, NSString *body, NSTimeInterval tmo) { return UHttp(url, body, tmo); }

__attribute__((constructor))
static void BSUtilInit(void) {
    @autoreleasepool { BUEvt(@"[util] log/file/md5/json/http ready"); }
}
