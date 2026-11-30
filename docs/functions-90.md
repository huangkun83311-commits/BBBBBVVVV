# bs_unlock.dylib 90 个函数全量对照表（自动生成，供还原勾项）

> 生成方式：lief 读 Mach-O（`ENCRYPTION_INFO_64 crypt id=0`，未加密）+ 符号表定 90 个函数边界 + capstone arm64 反汇编，逐函数提取 `bl` 目标与 `__cstring` 引用。

> 达标标准：**功能一致**，不要求变量名、注释、结构体与原版相同。每写完一个在本表勾掉。

| # | 函数 | 偏移 | 大小 | 调用 | 引用日志/字符串 | 状态 |
|---|---|---|---|---|---|---|
| 0 | `_bs_hook_connect` | 0x0 | 1732 B | _off_start, _bs_log, _off_allow_pc_net, _bs_pc_ip_of_plist, _off_ip_str, _off_deny | connect ⏎ conf ⏎ [stat] connect 60.204.159.47:%d -> %s (%s) (#%ld) ⏎ [off] connect 43.154.19.236:%d intercepted -> in-proc stub ⏎ [s2] connect 43.154.19.236:%d -> %s:%d (%s) (#%ld) ⏎ [blk] connect 43.154.19.236:%d blocked (#%ld) ⏎ 60.204.159.47 ⏎ 106.52.43.129 ⏎ [s2] connect 60.204.159.47:%d -> %s:% | ☐ |
| 1 | `_bs_hook_getaddrinfo` | 0x6c4 | 452 B | _bs_log | vps.beibeiplay.com ⏎ [s2] dns vps.beibeiplay.com -> %s (%s) (#%ld) ⏎ 7891 ⏎ getaddrinfo ⏎ [blk] getaddrinfo vps.beibeiplay.com blocked (#%ld) | ☐ |
| 2 | `_bs_hook_sendto` | 0x888 | 708 B | _off_allow_pc_net, _bs_log | 106.52.43.129 ⏎ sendto ⏎ [off] egress %s %s:%d denied (not in allowlist) (#%ld) | ☐ |
| 3 | `_bs_hook_sendmsg` | 0xb4c | 596 B | _off_allow_pc_net, _off_deny | 106.52.43.129 ⏎ sendmsg | ☐ |
| 4 | `_bs_hook_seckeyencrypt` | 0xda0 | 364 B | _bs_log | [off] R captured %02x%02x%02x%02x..%02x%02x%02x%02x (pad=%d) ⏎ SecKeyEncrypt | ☐ |
| 5 | `-[BSAutosvcHelper as_scanViews:]` | 0xf0c | 920 B | _bs_log | [autosvc] start-service switch already ON -> consume marker (no-op) ⏎ [autosvc] start-service switch -> set ON + valueChanged sent ⏎ [autosvc] button found -> tap (title=%s) | ☐ |
| 6 | `_bs_log` | 0x12a4 | 364 B | _bs_log_rotate | /var/mobile/Media/bs_unlock.log ⏎ /var/mobile/Media/bs_evt.log ⏎ [%ld.%03ld] %s ⏎ /tmp/bs_unlock.log | ☐ |
| 7 | `-[BSAutosvcHelper as_tryTap]` | 0x1410 | 844 B | _bs_log | [autosvc] windows=%lu ⏎ [autosvc] win key=%d hidden=%d rootVC=%s presented=%s ⏎ [autosvc] UI dump done (tries=%d, lines=%d) | ☐ |
| 8 | `-[BSAutosvcHelper as_dump:depth:]` | 0x175c | 652 B | _bs_log | [autosvc][dump] %s | ☐ |
| 9 | `-[BSAutosvcHelper as_tick:]` | 0x19e8 | 452 B | _bs_log | /var/mobile/Media/BetaScreenTYMDESUJCX8T/.autosvc_pending ⏎ [autosvc] give up after %d tries (button not found; marker kept, retry next app start) ⏎ [autosvc] marker gone -> stop tapping ⏎ /var/mobile/Media/BetaScreenTYMDESUJCX8T/.autosvc_done_%ld ⏎ [autosvc] tapped but rename failed (errno=%d) ⏎ [a | ☐ |
| 10 | `-[BSAutosvcHelper as_active:]` | 0x1bac | 308 B | _bs_log | /var/mobile/Media/BetaScreenTYMDESUJCX8T/.autosvc_pending ⏎ [autosvc] did-become-active, tap already in progress (tries=%d) ⏎ [autosvc] did-become-active with pending marker -> kickoff again | ☐ |
| 11 | `-[BSAutosvcHelper as_setup]` | 0x1ce0 | 112 B | - | - | ☐ |
| 12 | `+[BSAutosvcHelper as_kickoff]` | 0x1d50 | 92 B | - | - | ☐ |
| 13 | `___29+[BSAutosvcHelper as_kickoff]_block_invoke` | 0x1dac | 80 B | - | - | ☐ |
| 14 | `_bs_entry` | 0x1dfc | 96 B | - | - | ☐ |
| 15 | `_bs_bootstrap` | 0x1e5c | 4596 B | _bs_log, _bs_offline_apply, _bs_s2_apply, _bs_token_selfheal, _bs_devinfo_query, _bs_pc_ip_of_plist, _bs_inject_mh, _bs_ensure_payload_key, _bs_refresh_so_vers, _bs_ensure_extra_key | BetaScreenTYMDESUJCX8T ⏎ BetaScreenTYMDESUJCX8TAgent ⏎ 60.204.159.47 ⏎ /var/mobile/Media/bs_pull.conf ⏎ host ⏎ agent image not found (count=%u) ⏎  did-become-active with pending marker -> kickoff again ⏎ port ⏎ tick ⏎ enable ⏎ token ⏎ hbmiss ⏎ moddir ⏎ mode ⏎ sosync ⏎ probeupl ⏎ mhdump ⏎ ekonly ⏎ au | ☐ |
| 16 | `_bs_block_init` | 0x3050 | 708 B | _bs_log, _rebind_symbols | BetaScreenTYMDESUJCX8T ⏎ /var/mobile/Media/bs_pull.conf ⏎ /var/mobile/Media/BetaScreenTYMDESUJCX8T/bs_pull.conf ⏎ [blk] blockvps=0 -> hooks installed, BLOCK DISABLED (s2 redirect still on) ⏎ 43.154.19.236 ⏎ [blk] net block installed rc=%d fish=%d/%d interpose=on active=%d (vps.beibeiplay.com / 43.15 | ☐ |
| 17 | `_off_allow_pc_net` | 0x3314 | 288 B | _bs_pc_ip_of_plist | - | ☐ |
| 18 | `_off_ip_str` | 0x3434 | 104 B | - | - | ☐ |
| 19 | `_off_deny` | 0x349c | 232 B | _bs_log | [off] egress %s %s:%d denied (not in allowlist) (#%ld) | ☐ |
| 20 | `_off_start` | 0x3584 | 368 B | _bs_log | 60.204.159.47 ⏎ [off] socketpair fail errno=%d ⏎ [off] pthread_create fail rc=%d ⏎ [off] dup2 fail errno=%d | ☐ |
| 21 | `_bs_pc_ip_of_plist` | 0x36f4 | 192 B | _bs_read_file | /var/mobile/Media/BetaScreenTYMDESUJCX8T/app.plist ⏎ <key>ip</key> ⏎ <string> ⏎ come-active with pending marker -> kickoff again ⏎ </string> | ☐ |
| 22 | `_off_worker` | 0x37b4 | 3444 B | _bs_log, _bs_evt, _off_state_read_ex, _off_state_write | CC_MD5 ⏎ CCCrypt ⏎ [off] !! hdr probe fail accn=%zu head=%02x%02x%02x%02x%02x%02x%02x%02x -> fallback 208 ⏎  PROBE_FAIL ⏎ [off] pkt len probed=%d (R=0x%02x x32) ⏎ [off] #%d cmd pkt len=%d (autodetect) ⏎ [off]  ⏎ [off] #%d 16 = accepted, vendor chain fully bypassed ⏎ [off] #%d 262 -> 38 (M=%02x%02x%0 | ☐ |
| 23 | `_off_state_read_ex` | 0x4528 | 336 B | - | /var/mobile/Media/BetaScreenTYMDESUJCX8T/.bs_off_state ⏎ %ld %15s %d %ld | ☐ |
| 24 | `_off_state_write` | 0x4678 | 276 B | _off_state_read_ex | stall ⏎ %ld %s %d %ld ⏎ /var/mobile/Media/BetaScreenTYMDESUJCX8T/.bs_off_state | ☐ |
| 25 | `_bs_evt` | 0x478c | 268 B | _bs_log | [%ld.%03ld] %s ⏎ /var/mobile/Media/bs_evt.log | ☐ |
| 26 | `_bs_read_file` | 0x4898 | 216 B | - | - | ☐ |
| 27 | `_bs_log_rotate` | 0x4970 | 452 B | _bs_raw_line | %s.tmp ⏎ [log] rotated %s (%ld -> ~%ld B) | ☐ |
| 28 | `_bs_raw_line` | 0x4b34 | 232 B | - | [%ld.%03ld] %s | ☐ |
| 29 | `_bs_so_sync_thread` | 0x4c1c | 3276 B | _bs_evt, _bs_read_beta_ver, _bs_prj_guard_check, _bs_relay_addr, _bs_log, _bs_http_get_ex_tmo, _bs_json_pick_str, _bs_md5_file, _bs_dl_beta_relay, _bs_scan_so_vers, _bs_ensure_extra_key, _bs_so_repair_pull, _bs_refresh_so_vers, _bs_write_file_atomic, _bs_md5_buf, _bs_so_state_write | [so] sync thread start tick=%ds sosync=%d sofollow=%d host=%s:%d ⏎ [so] local beta.so MISSING/unreadable -> force full sync (self-heal) ⏎ http://%s:%d/ver?prj=%s&key=%s&relay=1 ⏎ [ip] host empty (BS_HOST_DEF broken?) ⏎ [so] no host -> skip sync ⏎ [so] no relay center for /ver -> skip sync (cloud fal | ☐ |
| 30 | `_bs_probe_thread` | 0x58e8 | 3380 B | _bs_log, _kh_expand, _kh_dec_block, _bs_read_beta_ver, _bs_mh_snapshot, _bs_read_file, _bs_http_post_key, _kh_test_key, _bs_evt, _bs_mh_export | (set) ⏎ (none) ⏎ [probe]  ⏎ /var/mobile/Media/BetaScreenTYMDESUJCX8T/bs_probe_last ⏎ [probe] resume: last reported ver=%s (disk) -> skip until change ⏎ [keyhunt] AES selftest FAIL -> keyhunt disabled ⏎ [probe] ver=%s not in dict yet (n=%d) -> retry next tick ⏎ /var/mobile/Media/BetaScreenTYMDESUJCX8 | ☐ |
| 31 | `_bs_mhdump_thread` | 0x661c | 208 B | _bs_log, _bs_mh_export, _bs_mh_snapshot | [mhdump] watchdog thread start (15s poll, dict must be non-empty) ⏎ [mhdump] dict still nil (try %d) -> wait 15s ⏎ [mhdump] switch off -> thread exit | ☐ |
| 32 | `_bs_inject_mh` | 0x66ec | 1876 B | _bs_read_beta_ver, _bs_verhex_to_bytes, _bs_log, _bs_http_get_ex_tmo | [mh] beta.so ver unknown -> fallback ⏎ (none) ⏎ [mh] ver changed -> %s (was '%s'), re-inject ⏎ http://%s:%d/key?prj=%s&ver=%s&key=%s ⏎ [ip] host empty (BS_HOST_DEF broken?) ⏎ http://%s:%d/key?prj=%s&ver=%s ⏎ no builtin, retry later ⏎ builtin fallback HIT ⏎ [mh] no host -> %s ⏎ no builtin ⏎ [mh] clou | ☐ |
| 33 | `_bs_ensure_payload_key` | 0x6e40 | 916 B | _bs_log, _bs_http_get_ex_tmo | http://%s:%d/key?prj=%s&ver=020909&key=%s ⏎ [ip] host empty (BS_HOST_DEF broken?) ⏎ http://%s:%d/key?prj=%s&ver=020909 ⏎ use builtin ⏎ [mh] payload cloud key MISS ver=020909 n=%lu -> %s ⏎ [mh] payload key injected ver=%02x%02x%02x cloud=%d n=%lu ⏎ [mh] payload dict build failed ⏎ [mh] payload cloud  | ☐ |
| 34 | `_bs_refresh_so_vers` | 0x71d4 | 572 B | _bs_read_file, _bs_scan_so_vers, _bs_log | /var/mobile/Media/BetaScreenTYMDESUJCX8T/beta.so ⏎ %s%02x%02x%02x ⏎ [mh] scan beta.so (%ld B) -> %d ver(s): %s | ☐ |
| 35 | `_bs_ensure_extra_key` | 0x7410 | 980 B | _bs_verhex_to_bytes, _bs_log, _bs_http_get_ex_tmo, _bs_mh_merge_key | http://%s:%d/key?prj=%s&ver=%s&key=%s ⏎ [ip] host empty (BS_HOST_DEF broken?) ⏎ [mh] extra key %s: no host ⏎ http://%s:%d/key?prj=%s&ver=%s ⏎ led errno=%d ⏎ injected ⏎ [mh] extra key OK ver=%s (builtin fallback) ⏎  (gate) ⏎ [mh] extra key MISS ver=%s n=%lu%s ⏎ cached-offline ⏎ [mh] extra key OK ver= | ☐ |
| 36 | `_bs_verwatch` | 0x77e4 | 348 B | _bs_log, _bs_inject_mh, _bs_ensure_payload_key, _bs_refresh_so_vers, _bs_ensure_extra_key | [ver] verwatch start (tick=%ds) ⏎ %02x%02x%02x ⏎ ,%s, ⏎ [mh] ekonly: %d/%d vers skipped (whitelist=%s) | ☐ |
| 37 | `_bs_cardwatch` | 0x7940 | 7884 B | _bs_card_device_id, _bs_log, _bs_patch_text_word, _bs_pc_ip_of_plist, _bs_card_login, _bs_prj_guard_check, _bs_evt, _bs_wipe_local_modules | /var/mobile/Media/BetaScreenTYMDESUJCX8T ⏎ %s/bs_card.txt ⏎ [card] cache loaded expire=%ld lastok=%ld card=%.20s... kicked=%.20s (%ld) ⏎ [card] vt setter neutralized (ret @ +0xd94c) -> display ours ⏎ [card] st setter write nop (0xd8fc) -> display ours ⏎ [hook] target=%p first_insn=0x%08x ⏎ [hook] ab | ☐ |
| 38 | `_bs_watchdog` | 0x980c | 14496 B | _bs_evt, _bs_md5_buf, _bs_so_state_write, _bs_log, _bs_inject_modules, _bs_ar_run_is_center, _bs_so_state_read, _bs_ar_stop_kind, _bs_count_local_modules, _bs_count_from | /var/mobile/Media/BetaScreenTYMDESUJCX8T/.bs_ar ⏎ t=%ld armed=%d lst=%d att=%d hold=%ld last=%ld next=%ld gu=%d gts=%ld up=%d hard=%d vfy=%ld hv=%ld ⏎ t=%ld armed=%d lst=%d att=%d last=%ld next=%ld gu=%d gts=%ld ⏎ t=%ld armed=%d att=%d last=%ld next=%ld gu=%d gts=%ld ⏎ [ar] stale verify window from  | ☐ |
| 39 | `_bs_puller` | 0xd0ac | 7948 B | _bs_log, _bs_deveid_resolve, _bs_devinfo_query, _bs_conf_set_key, _bs_evt, _bs_q_live, _bs_http_get_ex_tmo, _bs_json_pick_str, _bs_s2_apply, _bs_offline_apply, _bs_card_login, _bs_prj_guard_check, _bs_http_post_key, _bs_json_str, _bs_md5_file, _bs_md5_buf, _bs_killswitch | [pull] puller thread start, base=%p first_delay=%ds tick=%ds fast=%ds ⏎ [pull] delay over, entering loop (enable=%d) ⏎ [pull] woken by card activation, %ds early ⏎ ?key=%s ⏎ [id] identity follows vendor live %.8s -> %.8s (source=agent TLV) conf_write=%d ⏎ [id] token settled %.8s (src=agent.dev_id) c | ☐ |
| 40 | `_bs_token_selfheal` | 0xefb8 | 204 B | _bs_deveid_resolve, _bs_conf_set_key, _bs_evt | [id] token adopted %.8s (src=agent.dev_id) conf_write=%d ⏎ [id] token empty: dev_id not ready -> defer (no hw.serial, no random, no fallback) | ☐ |
| 41 | `_bs_s2_apply` | 0xf084 | 628 B | _bs_log | vendor ⏎ [s2] cleared (was %s:%d) src=%s ⏎ [s2] cleared (already off) src=hb ⏎ [s2] cleared (vendor passthrough) src=%s ⏎ (off) ⏎ [s2] bad value '%s' src=%s (kept %s) ⏎ [s2] applied %s:%d src=%s | ☐ |
| 42 | `_bs_offline_apply` | 0xf2f8 | 224 B | _bs_log | false ⏎ server2 fully in-process, zero vendor traffic ⏎ vendor passthrough ⏎ [off] offline=%d (%s) src=%s | ☐ |
| 43 | `_bs_devinfo_query` | 0xf3d8 | 1268 B | _bs_pc_ip_of_plist | kern.hostname ⏎ hw.machine ⏎ kern.osproductversion ⏎ 0123456789ABCDEF ⏎ &nm=%s&md=%s&ov=%s ⏎ ck ⏎ &dv=v6.93 ⏎ &pc=%s | ☐ |
| 44 | `_bs_conf_set_key` | 0xf8cc | 856 B | - | /var/mobile/Media/bs_pull.conf ⏎ token ⏎ %s=%s ⏎ me-active with pending marker -> kickoff again ⏎ %s.tmp | ☐ |
| 45 | `_bs_deveid_resolve` | 0xfc24 | 1828 B | _bs_log, _bs_evt | get_script_dev_id ⏎ g_script_dev_id ⏎ [deveid] agent symbols getter=%s slot=%s ⏎ [deveid] WAITING %lds: agent TLV not ready -> refuse to invent (no cache by design, v6.76) ⏎ (none) ⏎ [deveid] authoritative changed %.32s -> %.32s (src=agent TLV, v6.76) ⏎ [deveid] authoritative=%.32s (src=agent TLV, v | ☐ |
| 46 | `_bs_read_beta_ver` | 0x10348 | 288 B | _bs_log | /var/mobile/Media/BetaScreenTYMDESUJCX8T/beta.so ⏎ %02x%02x%02x ⏎ [mh] open beta.so failed errno=%d pid=%d (suppress 300s) ⏎ [mh] beta.so too short (r=%d) | ☐ |
| 47 | `_bs_prj_guard_check` | 0x10468 | 360 B | _bs_log, _bs_evt, _bs_so_state_write | /var/mobile/Media/BetaScreenTYMDESUJCX8T/beta.so ⏎ [prj guard]  ⏎ [prj guard] disk_ver=%06x card=%s -> mismatch, force resync ⏎ /var/mobile/Media/BetaScreenTYMDESUJCX8T/.bs_prj_guard ⏎ disk_ver=%06x | ☐ |
| 48 | `_bs_relay_addr` | 0x105d0 | 544 B | _bs_pc_ip_of_plist | conf sohost ⏎ app.plist ⏎ %u.%u.%u.%u ⏎ peer discovery | ☐ |
| 49 | `_bs_json_pick_str` | 0x107f0 | 444 B | - | - | ☐ |
| 50 | `_bs_md5_file` | 0x109ac | 1812 B | - | 0123456789abcdef | ☐ |
| 51 | `_bs_so_repair_pull` | 0x110c0 | 1092 B | _bs_dl_beta_relay, _bs_log, _bs_md5_buf, _bs_scan_so_vers, _bs_ensure_extra_key, _bs_write_file_atomic, _bs_evt, _bs_so_state_write | [so] repair: header ver mismatch (%02x%02x%02x != %s) -> abort ⏎ [so] repair: download failed -> keep local, retry in %ds ⏎ [so] repair: download md5 %s != cloud %s -> abort (relay stale?) ⏎ [so] repair: download md5 verified (%s) ⏎ %02x%02x%02x ⏎ ,%s, ⏎ [so]  ⏎ [so] repair gate: key %s unavailable  | ☐ |
| 52 | `_bs_dl_beta_relay` | 0x11504 | 576 B | _bs_relay_addr, _bs_log, _bs_http_get_ex_tmo | [so] download via relay %s:%d (%s) ⏎ http://%s:%d/script/beta.so?prj=%s&ver=%s&key=%s ⏎ [so] no relay center found (sohost/discovery/app.plist all empty) -> skip this tick (cloud fallback DISABLED) ⏎ http://%s:%d/script/beta.so?prj=%s&ver=%s ⏎ [so] relay %s:%d failed (got %lu B, min=%lu) -> keep loc | ☐ |
| 53 | `_bs_scan_so_vers` | 0x11744 | 352 B | - | - | ☐ |
| 54 | `_bs_write_file_atomic` | 0x118a4 | 352 B | _bs_log | /var/mobile/Media/BetaScreenTYMDESUJCX8T/beta.so ⏎ %s.sync.tmp ⏎ [so] rename failed errno=%d ⏎ [so] open tmp failed errno=%d ⏎ [so] write short %lu/%lu errno=%d | ☐ |
| 55 | `_bs_so_state_write` | 0x11a04 | 416 B | - | /var/mobile/Media/BetaScreenTYMDESUJCX8T/.bs_so_state ⏎ %s.tmp ⏎ applied= ⏎ md5=%s size=%ld disk=%ld pend=%d applied=%ld | ☐ |
| 56 | `_bs_http_get_ex_tmo` | 0x11ba4 | 580 B | _bs_log | [pull] bad url %s ⏎ [pull] timeout %s | ☐ |
| 57 | `___bs_http_get_ex_tmo_block_invoke` | 0x11de8 | 288 B | _bs_log | [pull] err code=%ld ⏎ [pull] http %ld for %s | ☐ |
| 58 | `___copy_helper_block_e8_32o` | 0x11f08 | 16 B | - | - | ☐ |
| 59 | `___destroy_helper_block_e8_32o` | 0x11f18 | 12 B | - | - | ☐ |
| 60 | `_bs_md5_buf` | 0x11f24 | 1284 B | - | 0123456789abcdef | ☐ |
| 61 | `_bs_mh_snapshot` | 0x12428 | 416 B | _bs_log | present ⏎ [probe] mh snapshot n=%d: ⏎  %02x%02x%02x ⏎ [probe] mh snapshot empty (dict=%s) | ☐ |
| 62 | `_bs_mh_export` | 0x125c8 | 576 B | _bs_log, _bs_evt | /var/mobile/Media/BetaScreenTYMDESUJCX8T/mh_dump.txt ⏎ %02x ⏎ %02x%02x%02x  ⏎ [mhdump] snapshot empty -> skip ⏎ [mhdump] open %s failed errno=%d ⏎ [mhdump]  ⏎ [mhdump] exported %d keys to mh_dump.txt | ☐ |
| 63 | `___bs_mh_snapshot_block_invoke` | 0x12808 | 228 B | - | - | ☐ |
| 64 | `_kh_expand` | 0x128ec | 292 B | - | - | ☐ |
| 65 | `_kh_dec_block` | 0x12a10 | 1032 B | - | - | ☐ |
| 66 | `_kh_test_key` | 0x12e18 | 432 B | _kh_expand, _kh_dec_block | - | ☐ |
| 67 | `_bs_http_post_key` | 0x12fc8 | 712 B | _bs_log | [probe] post timeout %s ⏎ [probe] bad url %s | ☐ |
| 68 | `___bs_http_post_key_block_invoke` | 0x13290 | 276 B | _bs_log | [probe] post err code=%ld ⏎ [probe] post http %ld | ☐ |
| 69 | `_bs_verhex_to_bytes` | 0x133a4 | 412 B | - | - | ☐ |
| 70 | `_bs_mh_merge_key` | 0x13540 | 312 B | _bs_log | [mh] extra dict build failed | ☐ |
| 71 | `_bs_card_device_id` | 0x13678 | 256 B | _bs_deveid_resolve, _bs_log | [card] device_id=%.32s (src=agent.dev_id) | ☐ |
| 72 | `_bs_card_login` | 0x13778 | 984 B | _bs_http_post_key, _bs_log | /api/client/login ⏎ http://%s%s ⏎ {"card":"%s","device_id":"%s","nonce":"%016llx","act":"new"} ⏎ {"card":"%s","device_id":"%s","nonce":"%016llx"} ⏎ application/json ⏎ "code" ⏎ [card] login skipped: device_id pending (agent dev_id not ready) ⏎ [card] network fail (no response) ⏎ "expires_ts" ⏎ nput ⏎ | ☐ |
| 73 | `_bs_wipe_local_modules` | 0x13b50 | 296 B | - | .lua ⏎ %s/%s | ☐ |
| 74 | `_bs_patch_text_word` | 0x13c78 | 376 B | _bs_log | [card] text patch: vm_allocate fail kr=%d ⏎ [card] text patch: tmp mprotect RX fail errno=%d ⏎ [card] text patch: vm_remap fail kr=%d ⏎ [card] text patch: dst mprotect RX fail errno=%d (cur=%d mx=%d) | ☐ |
| 75 | `_bs_bb_state_hook` | 0x13df0 | 280 B | _bs_log | (null) ⏎ [statehook] #%lu st=%d msg=%s | ☐ |
| 76 | `_bs_ar_run_is_center` | 0x13f08 | 700 B | - | agent run script ⏎ begin run script ⏎ begin process run script msg ⏎ [%d/%d/%d %d:%d:%d] ⏎ begin process operate script msg ⏎ ect | ☐ |
| 77 | `_bs_so_state_read` | 0x141c4 | 516 B | - | /var/mobile/Media/BetaScreenTYMDESUJCX8T/.bs_so_state ⏎ md5= ⏎ l ⏎ size= ⏎ pend= ⏎ applied= ⏎ tick ⏎ disk= | ☐ |
| 78 | `_bs_ar_stop_kind` | 0x143c8 | 1132 B | - | begin run script ⏎ run script msg ⏎ agent stop script ⏎ begin process stop script msg ⏎ begin process operate script msg ⏎ recv auth failed ⏎ run script error ⏎ ect ⏎ e n=%d ⏎ tcp connect server timeout ⏎ connect server failed ⏎ tcp connect failed ⏎ no network ⏎ connect remote server ⏎  success ⏎ bs | ☐ |
| 79 | `_bs_count_local_modules` | 0x14834 | 156 B | - | .lua | ☐ |
| 80 | `_bs_inject_modules` | 0x148d0 | 580 B | _bs_log | [mod] injected %s (%lu bytes) ⏎ [mod] read failed: %s ⏎ [mod] no local modules at %s ⏎ [mod] done n=%d dict=%p | ☐ |
| 81 | `_bs_count_from` | 0x14b14 | 296 B | - | - | ☐ |
| 82 | `_bs_killswitch` | 0x14c3c | 308 B | _bs_log, _bs_count_local_modules, _bs_wipe_local_modules |  + wipe modules ⏎ lost ⏎ denied ⏎  (keep modules) ⏎ [kill] TRIGGERED (%s) miss=%d -> stop script%s ⏎ [kill] OPER_STOP issued (resumable=%d) ⏎ [kill] KEEP %d module file(s) at %s (transient net loss, will auto-resume) ⏎ [kill] wiped %d module file(s) at %s | ☐ |
| 83 | `_bs_q_live` | 0x14d70 | 420 B | _off_state_read_ex, _bs_log | stall ⏎ &of=%s&ofn=%d ⏎ [off] hb carries of=stall ofn=%d (stub side already alarmed) ⏎  did-become-active with pending marker -> kickoff again ⏎ &cc=%s | ☐ |
| 84 | `_bs_json_str` | 0x14f14 | 188 B | - | - | ☐ |
| 85 | `_rebind_symbols_image` | 0x14fd0 | 200 B | _rebind_symbols_for_image | - | ☐ |
| 86 | `_rebind_symbols_for_image` | 0x15098 | 500 B | _perform_rebinding_with_section | __LINKEDIT ⏎ __DATA ⏎ __DATA_CONST ⏎ ted | ☐ |
| 87 | `_rebind_symbols` | 0x1528c | 220 B | _rebind_symbols_for_image | - | ☐ |
| 88 | `__rebind_symbols_for_image` | 0x15368 | 20 B | - | - | ☐ |
| 89 | `_perform_rebinding_with_section` | 0x1537c | 428 B | - | - | ☐ |