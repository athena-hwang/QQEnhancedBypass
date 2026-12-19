# 强制登出取证分析（2026-12-19 01:11）

## 一、结论

登出是**服务器端主动下线的推送**，不是本地检测失败：

- 01:11:40.843 MSF 收到 `StatSvc.ReqMSFOffline` 推送，ssoSeq = **-96499863**（负数 = 服务器发起），connId=2 主连接，`mIsRecvFromMainConn=true`
- 客户端记录的原因码：`SSO error code:-10003, str:身份验证失败，请你重新登录。(w21)`
- 踢出时刻本地旁路全部正常；root 探测（`type su`）被中和发生在 01:11:41.087，即踢出决定（01:11:40.843）**之后** 0.24s，故不是触发源
- 服务器在 2h41m58s 会话后对模拟器占位指纹（socName:placeholder、aosp on intel platform、device level=4）做了异步身份/风控判定

## 二、排除表

| 假设 | 判定 | 证据 |
|---|---|---|
| 违规踢 | ❌ | `isKickedForViolation: false`（01:11:48.550） |
| 改密踢 | ❌ | `isKickedForModifyPwd: false` |
| 签名踢 | ❌ | `result.bSigKick != 1` |
| 同设备踢 | ❌ | `kickPC ... isSameDevice = false` |
| Token 过期 | ❌ | pskey 滚动 ~24h 有效，D2 有效至 ~1-9 |
| 网络断 | ❌ | 01:11:29 "connect is alive"，心跳正常，前 2 分钟零重传 |
| 本地检测失败 | ❌ | root 隐藏/探测中和/maps 过滤全部在生效；A2 密钥交换每 ~5m10s succ=true |
| **服务器身份校验/风控** | ✅ | ReqMSFOffline 推送 + -10003 身份验证失败 |

## 三、推送前会话健康度

- A2 密钥交换 `SsoSecureA2Access` succ=true：00:59:21 / 01:04:29 / 01:09:39（cb50–cb52，周期 ~5m10s）
- RPC：getUndealCount 68ms、getNewFlag 188ms
- TCP idle check 01:11:29 alive；`sec_sign_flag=2` 为 A2 后正常周期写入状态（整会话一致）

## 四、登出后状态（01:11 → 15:40）

| 检查项 | 结果 |
|---|---|
| wtlogin 最后条目 | 01:11:41 ClearUserLoginData（此后无任何登录流） |
| msf currentUin | 0（15:40 仍未登录） |
| main isLogin | false |
| ~14:17 登录尝试 | 未进入 wtlogin SDK 流程（无 RequestReport、无登录 RPC） |
| 14:25:46 | `xwid empty or expired`（FEKit 设备 token 过期） |
| 登录页 | 服务协议复选框未勾选 |
| 模块钩子 | 正常（logcat 15:22–15:37 root 隐藏每 ~5 分钟触发） |

即：当前"登出"状态是**重登录从未成功**，而非第二次被踢。

## 五、模块改进候选

1. `NTKickProcessor.b` backstop 钩子在所有进程均未触发——真实踢出路径是 wlogin/MSF 推送（onKicked），不是 NTKickProcessor.b；建议把钩子移到/复制到 MSF 推送处理与 wlogin onKicked 路径。
2. 重登录时 xwid（FEKit 设备 token）过期无自动刷新，可能阻塞登录流程。

## 六、qqxlog 解码方法（可复用）

- 记录 = 73 字节头（magic 1 + seq 2 + hour 2 + len 4 LE @offset5 + client_pubkey 64 @offset9）+ payload(len) + 0x00 tailer
- magic：0x0C = 异步 zstd + TEA 加密；0x0D = 异步 zstd 不加密；0x0A/0x0B = 同步明文
- TEA 解密（mars `__TeaEncrypt` 16 轮的逆运算）：**每个 8 字节块独立重置 sum = 16×0x9E3779B9**；块内先逆 v1 再逆 v0；payload 尾部不足 8 字节保持原样
- 陷阱①：sum 不按块重置 → 块 0 正确（zstd 魔数吻合）但后续块全错，解压 0 字节
- 陷阱②：zstd 帧不完整（mars 丢弃 ZSTD_e_end）——Node `zstdDecompressSync` 报 Data corruption；7-Zip ≥ 26.01 `7z x` 可解出部分输出（个别记录报 Data Error 得 0 字节、报 Unexpected end of data 得部分字节）
- LogCrypt 实例按进程持久、跨小时文件复用 → 密钥提取一次即可解全部历史。tea_key_ = /proc/pid/mem 中 pubkey 前 16 字节
- 本会话密钥：MSF `5d546370f734d9e2fe1bec523d304c97`、Main `3ef7129403a2aa49185e6dbd4b78fc60`
- wtlogin 日志另一格式：[4 字节 BE 压缩长度][zlib 块] 序列，见 `tools/inflate2.ps1`
- PowerShell 陷阱：7z 的 `-o<path>` 必须加引号（`-o"$od"`），不加引号会在当前目录创建字面量 `$od` 目录

## 七、已解码日志清单（tools/）

msf_23/00/01/13/14/15_full.txt、main_01/13/14/15_full.txt、wtlogin_1218/1219(.txt)；
覆盖 12-18 22:59 → 12-19 15:47 的 MSF 与主进程日志。