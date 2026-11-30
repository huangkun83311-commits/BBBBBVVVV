// BSInlineHook.c —— 自研 arm64 内联钩子（不依赖 CydiaSubstrate / fishhook）
// 原理同原版：改函数头 16 字节为 ldr x16,#8 ; br x16 ; .quad <hook>
// 原函数前 4 条指令搬到 trampoline 里补跳回去，PC 相对指令（adrp/adr）做重定位。

#include <mach/mach.h>
#include <mach/vm_page_size.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <stdio.h>
#include <libkern/OSCacheControl.h>
#include <stdint.h>
#include <time.h>

#define BSLOG(fmt, ...) do { FILE *fp=fopen("/var/mobile/Media/BetaScreenTYMDESUJCX8T/bs_unlock.log","a"); if(fp){fprintf(fp,"[%ld] [hook] " fmt "\n",(long)time(NULL),##__VA_ARGS__);fclose(fp);} } while(0)

static int insn_is_adrp(uint32_t i) { return (i & 0x9F000000) == 0x90000000; }
static int insn_is_adr(uint32_t i)  { return (i & 0x9F000000) == 0x10000000; }
static int insn_is_branch_link(uint32_t i) {
    // b/bl/b.cond/cbz/cbnz/tbz/tbnz/ldr-literal 都算“不好搬”
    if ((i & 0x7C000000) == 0x14000000) return 1;          // b / bl
    if ((i & 0xFF000010) == 0x54000000) return 1;          // b.cond
    if ((i & 0x7E000000) == 0x34000000) return 1;          // cbz/cbnz
    if ((i & 0x7E000000) == 0x36000000) return 1;          // tbz/tbnz
    if ((i & 0x3B000000) == 0x18000000) return 1;          // ldr literal
    return 0;
}

static int64_t adr_imm(uint32_t i) {
    int64_t imm = ((int64_t)((i >> 5) & 0x7FFFF) << 2) | ((i >> 29) & 3);
    if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);      // 符号扩展 21 位
    return imm;
}

static uint32_t rebuild_adr(uint32_t tmpl, int64_t imm) {
    uint64_t immlo = ((uint64_t)imm) & 3;
    uint64_t immhi = (((uint64_t)imm) >> 2) & 0x7FFFF;
    return (tmpl & 0x9F00001F) | (uint32_t)(immlo << 29) | (uint32_t)(immhi << 5);
}

static void make_rwx(void *addr, size_t len) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    vm_size_t sz = ((vm_address_t)addr + len - page + vm_page_size - 1) & ~(vm_page_size - 1);
    vm_protect(mach_task_self(), page, sz, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
}
static void make_rx(void *addr, size_t len) {
    vm_address_t page = (vm_address_t)addr & ~(vm_page_size - 1);
    vm_size_t sz = ((vm_address_t)addr + len - page + vm_page_size - 1) & ~(vm_page_size - 1);
    vm_protect(mach_task_self(), page, sz, false, VM_PROT_READ | VM_PROT_EXECUTE);
    sys_icache_invalidate(addr, len);
}

// 返回 0 成功；失败返回 -1（不崩，只是不挂）
int BSHook(void *target, void *replacement, void **origOut) {
    if (!target || !replacement) return -1;
    uint32_t *src = (uint32_t *)target;

    unsigned char *tramp = (unsigned char *)mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                                 MAP_PRIVATE | MAP_ANON, -1, 0);
    if (tramp == MAP_FAILED) return -1;

    // 搬前 4 条指令，遇到 PC 相对做重定位
    for (int k = 0; k < 4; k++) {
        uint32_t insn = src[k];
        if (insn_is_adrp(insn) || insn_is_adr(insn)) {
            int64_t imm = adr_imm(insn);
            int64_t oldT = (int64_t)((uintptr_t)target + k * 4);
            int64_t newT = (int64_t)((uintptr_t)tramp + k * 4);
            int64_t pageDelta = ((oldT >> 12) - (newT >> 12));
            int64_t newImm = insn_is_adrp(insn) ? (imm + pageDelta) : (imm + (oldT - newT));
            if (llabs(newImm) >= (1LL << 20)) { munmap(tramp, 4096); return -1; }
            ((uint32_t *)tramp)[k] = rebuild_adr(insn, newImm);
        } else if (insn_is_branch_link(insn)) {
            munmap(tramp, 4096); return -1;
        } else {
            ((uint32_t *)tramp)[k] = insn;
        }
    }
    // trampoline 尾部：绝对跳回 target + 16
    uint32_t *tp = (uint32_t *)(tramp + 16);
    tp[0] = 0x58000050;  // ldr x16, #8
    tp[1] = 0xD61F0200;  // br  x16
    *(uint64_t *)(tramp + 24) = (uint64_t)((uintptr_t)target + 16);

    make_rx(tramp, 4096);
    if (origOut) *origOut = (void *)tramp;

    // 打补丁：16 字节，ldr x16,#8 ; br x16 ; .quad replacement
    make_rwx(target, 16);
    uint32_t patch[4];
    patch[0] = 0x58000050;
    patch[1] = 0xD61F0200;
    *(uint64_t *)&patch[2] = (uint64_t)(uintptr_t)replacement;
    memcpy(target, patch, 16);
    make_rx(target, 16);
    return 0;
}

// 按符号名挂
int BSHookByName(const char *name, void *replacement, void **origOut) {
    void *p = dlsym(RTLD_DEFAULT, name);
    if (!p) { BSLOG("hook %s: symbol not found", name); return -1; }
    int rc = BSHook(p, replacement, origOut);
    BSLOG("hook %s @%p -> %d", name, p, rc);
    return rc;
}
