# off 拦截层还原规格（从 bs_unlock.dylib strings 直读，非推测）

> 依据：`01_deb工程\assets\bs_unlock.dylib`（224000 B）全部可打印字符串 + 符号表。
> 原则：**全量还原，一个功能不删**。拦截、封禁、白名单都是业务核心，不是可裁项。

## 一、三层拦截（互不替代，必须同时存在）

| 层 | 触发对象 | 动作 | 证据串 |
|---|---|---|---|
| stub 接管 | `60.204.159.47:*` | `socketpair` + `dup2` 把 fd 换成本地一端，进程内 `_off_worker` 直接应答原厂授权协议 | `[off] connect %s:%d intercepted -> in-proc stub`、`[off] socketpair fail errno=%d`、`[off] dup2 fail errno=%d` |
| s2 改道 | `60.204.159.47` / `43.154.19.236` | 目标改写成 `statip:statport`（7880 时用 `photoport`） | `[s2] connect %s:%d -> %s:%d (%s)`、`[s2] applied %s:%d src=%s` |
| blk 封禁 | `43.154.19.236`、`vps.beibeiplay.com` | 连接直接拒绝、DNS 直接失败 | `[blk] connect 43.154.19.236:%d blocked`、`[blk] getaddrinfo vps.beibeiplay.com blocked` |

`blockvps` 是独立开关：`[blk] blockvps=0 -> hooks installed, BLOCK DISABLED (s2 redirect still on)` —— 钩子照装，只关阻断，改道不受影响。

## 二、出站白名单（egress）

`[off] egress %s %s:%d denied (not in allowlist)` —— 非白名单出站直接 deny。
白名单来源：`_bs_pc_ip_of_plist` 读 `app.plist` 里的中控 IP，日志 `[off] stat %s:%d -> %s (allowlisted pc)`。

即：**只有中控那台放行，其他一律拒绝**。这条是防止设备侧任何一方（原厂 so、竞品插件）往外发东西。

## 三、stub 应答机（最硬的一环）

日志串说明它是"运行时捕获 + 还原 key"，不是写死密钥：

```
[off] R captured %02x%02x%02x%02x..%02x%02x%02x%02x (pad=%d)
[off] key recovered (R=0x%02x x32, key=%02x%02x%02x%02x)
[off] key from captured R (brute failed)
[off] pkt len probed=%d (R=0x%02x x32)
[off] #%d cmd pkt len=%d (autodetect)
[off] #%d 262 -> 38 (M=%02x%02x%02x%02x..)
[off] #%d %zu -> 80 (auth ok)
[off] #%d 16 = accepted, vendor chain fully bypassed
[off] RESP80 hex len=%d (want 160)
[off] !! hdr probe fail accn=%zu head=%02x... -> fallback 208
[off] !! no key at all, reply will not decrypt
[off] stub idle %ds -> close (want=%d accn=%zu pkts=%d)
[off] rx buffer full (%zu want=%d) -> drop conn
```

流程：读到原厂报文 → 按长度分派（16 字节直接 accepted、262→38、其余→80）→ 从握手 R 里还原 key → 用 `off_aes_enc` 生成 80 字节应答（hex 160 字符）→ 写回 socketpair。
这是"厂商授权链被完全绕过"的实现，也是自写版必须逐字节对齐的一处。

## 四、完整 conf 键（就是行为清单）

`[conf] dylib=%s prj=%s port=%d tick=%d enable=%d mode=%s token=%s q=%s moddir=%s hbmiss=%d sosync=%d sofollow=%d probeupl=%d sotick=%d offstall=%d autoreload=%d crashresume=%d blockvps=%d egress=%d cardcheck=%d cardgrace=%d cardtick=%d cardhost=%s cardval=%s sohost=%s soport=%d appip=%s statip=%s`

共 27 项。当前仓库源码只实现了 host/port/tick/prj/devid/card/sohost/soport 这几项，其余（egress、blockvps、offstall、crashresume、sofollow、cardcheck、appip…）全部缺失。

## 五、卡密侧联动（与拦截同等重要）

```
[card] BLOCKED (verdict=invalid expire=%ld lastok=%ld) -> OPER_STOP + gates + wipe
[card] blocked wipe: dict + %d local module file(s), every tick
[card] taken over by another device, blocked: %.20s...
[card] newer input seen after kick -> unblock %.20s...
[card] verdict HELD: device_id pending (no server verdict yet, never block on unknown)
[hb] explicit deny -> immediate kill
[ar] matrix: center-stop is OUR killswitch (%lds ago) -> not blocking
```

即：判无效 → 停服务 + 关闸 + 清模块；被别的设备顶号 → 阻断；未知不阻断（`never block on unknown`）。

## 六、还原顺序（全量，不裁剪）

1. off 层：`_off_start` / `_off_allow_pc_net` / `_off_ip_str` / `_off_deny` / `_off_worker` / `_off_state_read_ex` / `_off_state_write` + `_bs_block_init` / `_bs_s2_apply` / `_bs_offline_apply`
2. net 钩子：`_bs_hook_connect` / `getaddrinfo` / `sendto` / `sendmsg` + interpose
3. key 链：`_bs_ensure_payload_key` / `inject_mh` / `seckeyencrypt`
4. 模块：`_bs_puller` / `inject_modules` / `wipe_local_modules`
5. so 同步：`_bs_so_sync_thread` / `dl_beta_relay` / `so_repair_pull`
6. 卡密与守护：`_bs_card_login` / `cardwatch` / `watchdog` / `probe_thread`
7. 上报与自愈：`_bs_devlog_upload` / `token_selfheal` / `killswitch`
8. UI 自动点按：`BSAutosvcHelper` 全族
