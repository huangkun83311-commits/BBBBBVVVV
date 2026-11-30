# off 层规格（代号化，功能 1:1）

> 依据：`bs_unlock.dylib`（224000 B，`crypt id=0` 未加密）符号表 + `__cstring`。
> 原则：**全量还原，一个功能不删**。放行、改道、阻断、进程内应答都是核心能力。
> 代号见 `docs/codenames.md`。

## 一、四层出站判定（互不替代）

| 层 | 触发对象 | 动作 | 证据串（已代号化） |
|---|---|---|---|
| 进程内应答 | U1:* | `socketpair` + `dup2` 换 fd，本地线程直接应答 | `[off] connect U1:%d intercepted -> in-proc stub`、`[off] socketpair fail errno=%d`、`[off] dup2 fail errno=%d` |
| 改道 | U1 / X1 | 目标改写成 `statip:statport`（7880 用 `photoport`） | `[s2] connect ... -> %s:%d (%s)`、`[s2] applied %s:%d src=%s` |
| 阻断 | X1、X2 | 连接拒绝 + DNS 失败 | `[blk] connect X1 blocked`、`[blk] getaddrinfo X2 blocked` |
| 白名单 | 其余出站 | 非白名单 deny | `[off] egress %s %s:%d denied (not in allowlist)` |

`blockvps` 是独立开关：`[blk] blockvps=0 -> hooks installed, BLOCK DISABLED (s2 redirect still on)`，钩子照装、只关阻断，改道不受影响。

白名单来源：`_bs_pc_ip_of_plist` 读 `app.plist` 里的中心地址，日志 `[off] stat %s:%d -> %s (allowlisted pc)`。

## 二、进程内应答机（最硬的一环）

日志串表明它是运行时捕获 + 还原，不是写死：

```
[off] R captured %02x... (pad=%d)
[off] key recovered (R=0x%02x x32, key=%02x%02x%02x%02x)
[off] key from captured R (brute failed)
[off] pkt len probed=%d (R=0x%02x x32)
[off] #%d cmd pkt len=%d (autodetect)
[off] #%d 262 -> 38 (M=%02x%02x%02x%02x..)
[off] #%d %zu -> 80 (q ok)
[off] #%d 16 = accepted, up chain fully bypassed
[off] RESP80 hex len=%d (want 160)
[off] !! hdr probe fail accn=%zu head=%02x... -> fallback 208
[off] !! no key at all, reply will not decrypt
[off] stub idle %ds -> close (want=%d accn=%zu pkts=%d)
[off] rx buffer full (%zu want=%d) -> drop conn
```

流程：读入 → 按长度分派（16 直接 accepted、262→38、其余→80）→ 从 R 帧还原 key → 生成 80 字节应答（hex 160）→ 写回 socketpair。

## 三、完整配置项（就是行为清单）

`[conf] dylib= prj= port= tick= enable= mode= token= q= moddir= hbmiss= sosync= sofollow= probeupl= sotick= offstall= autoreload= crashresume= blockvps= egress= cardcheck= cardgrace= cardtick= cardhost= cardval= sohost= soport= appip= statip=`

27 项。现有源码只覆盖其中 8 项。

## 四、状态机联动

```
[k] Q-BLOCKED (v=no expire=..) -> stop + gates + wipe
[k] blocked wipe: dict + %d local module file(s), every tick
[k] taken over by another device, blocked
[k] newer input seen after kick -> unblock
[k] v=hold: device_id pending (never block on unknown)
[h] explicit deny -> immediate kill
[a] matrix: center-stop is OUR killswitch -> not blocking
```

## 五、还原顺序

1. off 层：`_off_start` / `_off_allow_pc_net` / `_off_ip_str` / `_off_deny` / `_off_worker` / `_off_state_read_ex` / `_off_state_write` + `_bs_block_init` / `_bs_s2_apply` / `_bs_offline_apply`
2. 钩子：`_bs_hook_connect` / `getaddrinfo` / `sendto` / `sendmsg` + interpose
3. key 链：`_bs_ensure_payload_key` / `inject_mh` / `seckeyencrypt`
4. 模块：`_bs_puller` / `inject_modules` / `wipe_local_modules`
5. so 同步：`_bs_so_sync_thread` / `dl_beta_relay` / `so_repair_pull`
6. 条件与守护：`_bs_card_login` / `cardwatch` / `watchdog` / `probe_thread`
7. 上报与自愈：`_bs_devlog_upload` / `token_selfheal` / `killswitch`
8. 自动服务：`BSAutosvcHelper` 全族
