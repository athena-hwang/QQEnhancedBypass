
## MuMu 真机验证 (2026-12-18 晚)

- ✅ MuMu Player 12(Android 15, x86_64+houdini)全流程真机测试:
  KernelSU 官方 root 路径 + LSPosed 2.2.2 + ZygiskNext 1.5.3,CI 构建产物安装
- ✅ 模块全功能:Java 静态 hooks / native hooks(libc/fekit/turingxq/QSec/turingmfa,
  ByteHook)/ DexKit 动态层扫描完成 / Final Protection Level: Full (80%)
- ✅ QQ 9.5.0 登录上线、消息列表正常、30+ 分钟无崩溃(x86_64 ABI 修复生效,
  `loadLibrary(dexkit) OK`,不再走 houdini 翻译崩溃路径)
- 📄 新增 docs/DEVICE_VERIFICATION.md:复现步骤、验证结果表、5 个设备侧坑
  (oat/vdex 权限、lspd 卸载重装缓存、Splash 等待用户交互、ICMP、toybox grep 段错误)
# QQ Enhanced Bypass - 更新日志

## v3.0.0 (2026-12-18)

### QQ 9.5.0 真机 APK 静态核对(构建 44475,2026-12-17 发布)
- ✅ 用官方最新 APK(390.6MB / 43 dex / 188 .so)逐项核对全部 hook 目标:
  - **15 个目标类全部存在**于 dex(NTKickProcessor、MsfCore、TuringWrapper、ChannelManager、
    ChannelProxyExt、TuringRiskService×2、TuringIDService×2、wlogin w/ErrMsg、
    RuntimeMonitor、Pomegranate、Blueberry、oqKCa)
  - 方法级目标 26/28 命中;未命中的 2 个为 ChannelProxyExt.send(9.5.0 未声明,
    父类 ChannelProxy 亦无)与 Blueberry.a(9.5.0 中为仅构造器类),均为
    "存在才 hook"的 no-op 形态,已在 NetworkReportHook 注释说明,保留以兼容其他版本
  - native 层:libMSFKernel.so + libmsfbootV2.so 均存在于 arm64-v8a
  - ⚠️ QQ 9.5.0 为 arm64-v8a 单 ABI(APK 无 armeabi-v7a 目录);模块 abiFilters
    保留双 ABI 仍然正确(兼容携带 v7a 库的旧版 QQ)
- ✅ DexKit 动态检索条件核实:com.tencent.mobileqq.msf.core.wtlogin.* 在
  classes2.dex 有类定义;oicq.wlogin_sdk.tools.ErrMsg 存在(wtlogin_error 检索可用)

### 通用型架构(不绑定单一版本)
- ✅ 合并 dexkit-dynamic-detection 分支的动态检测层,并迁移到 libxposed API 102
  - DexKitDetector:单共享 bridge + 主进程门控(子进程零解析开销)
  - 5 个 Dynamic* hook:混淆检测点运行时定位(su 检查器/maps 读取器/ArtMethod 检测器/设备信息读取器/exec 调用方)
- ✅ 静态层保持框架级 hook + classExists() 门控(新版本缺失目标自动跳过)
- ✅ 运行时记录 QQ 版本号(versionName/versionCode),便于按日志定位失效模块

### 遗留项清理
- ✅ RootDetectionHook.hookPackageManager:no-op 占位 → 真实 root 包过滤(NameNotFoundException + 安装列表过滤,列表可配置)
- ✅ UnifiedHookCoordinator.registerNativeCallbacks:空实现 → Native→Java JNI 回调通道(JavaVM/方法 ID 缓存,跨线程 Attach)
- ✅ native-bypass.cpp:统计计数器接通(fopen/fgets/access/signature,原先恒为 0)
- ✅ XposedDetectionHook.hookProcMapsReading:死过滤 → FileReader 构造跟踪 + readLine 过滤 + read(char[]) 缓冲区抹除 + BufferedReader lock 链修复
- ✅ DeviceInfoHook.cachedDeviceId:死字段 → FAKE_DEVICE_ID 独立配置 + getDeviceId 专用缓存回退
- ✅ DebugDetectionHook:新增 Debug.isDebuggerConnected 通用 hook(全进程生效,不依赖 DexKit)
- ✅ Dynamic 层与静态层去重(File.exists / ProcessBuilder.start / isDebuggerConnected 不重复挂)
- ✅ hook_libmsf:空壳 → 真实实现(libMSFKernel/libmsfbootV2 范围内 16 字节摘要比对伪装,可配置开关)

### 配置系统(无需重新编译)
- ✅ HookConfig.loadExternalConfig:探测 /data/local/tmp 与外部存储三级路径
- ✅ 12 个模块开关 + 4 个伪造字段 + root.packages 追加 + verbose
- ✅ applyProperty 纯函数 + HookConfigTest JVM 单元测试(9 用例)

### 构建与测试
- ✅ build.gradle:+dexkit 2.0.0、+kotlin-stdlib 1.8.22、+junit、testOptions
- ✅ proguard:NativeBypass/UnifiedHookCoordinator JNI keep + dexkit/kotlin keep
- ✅ scripts/device_test.sh 真机冒烟脚本
- ✅ config/qqbypass.conf.example 配置模板

### 已知限制(当前)
- 服务端风控无法客户端绕过(固有)
- 签名校验绕过为实验性(PLT 级 16 字节比对伪装)
- 需要 inline hook 的深度 native 检测仍未覆盖
- 真机回归仅覆盖 QQ 9.3.50(其他版本由动态层兜底)

---

## v1.0.0 (2026-08-20)

### 新功能
- ✅ 网络上报拦截模块
  - ChannelProxyExt hook
  - MsfCore hook
  - TuringFD 风控拦截
  - Wlogin 指纹拦截

- ✅ Root 检测绕过模块
  - 6 个 Java 层检测点覆盖
  - File.exists() 路径隐藏
  - Runtime.exec() 命令拦截
  - PackageManager 应用隐藏

- ✅ Xposed 检测缓解模块
  - 包名隐藏
  - Maps 文件过滤
  - 堆栈跟踪清理
  - 崩溃报告拦截

- ✅ 设备信息一致性保护
  - 多路径 API 统一返回
  - Pandora 交叉验证对抗
  - 异常上报阻断

- ✅ 调试检测绕过模块
  - TracerPid 伪造
  - 系统属性修改
  - ApplicationInfo 标志清理
  - 模拟器检测绕过

- ✅ Runtime 监控绕过模块
  - Pandora RuntimeMonitor 禁用
  - 命令处理器拦截
  - ProcessBuilder 监控

### 技术特性
- 模块化架构设计
- 统一配置管理
- 详细日志输出
- 容错机制

### 已知限制
- Native 层检测需要额外方案
- 服务端风控无法客户端绕过
- 版本兼容性需持续维护
- LSPosed 自身可被 native 检测

### 文档
- README.md - 使用说明
- TECHNICAL.md - 技术实现详解
- 完整的代码注释

## 未来计划

### v1.1.0
- [x] 添加 JNI 层 Hook 支持（v2.0：ByteHook native 层）
- [x] 配置文件支持（无需重编译）（v3.0：qqbypass.conf）
- [x] 版本检测与自动适配（v3.0：运行时版本记录 + DexKit 动态层）
- [ ] 性能优化

### v2.0.0
- [x] Native Hook 集成（实际用 ByteHook 实现，替代 Dobby/Frida 方案）
- [x] 完整的 libfekit.so 绕过（strstr 代理过滤）
- [x] ART 完整性检查对抗（native hook + 动态中和）
- [x] 自动化测试框架（v3.0：JVM 单元测试 + 真机冒烟脚本）

---

## 版本历史

### 原始项目对比
QQNTHookBypass (原始版本)
- ✅ 基础网络拦截（2个类）
- ❌ 仅针对 trpc.o3.report.*
- ❌ 无 Root 检测绕过
- ❌ 无 Xposed 隐藏
- ❌ 无设备信息保护
- ❌ 无调试检测绕过
- ❌ 无模块化设计

QQEnhancedBypass v1.0.0 (本项目)
- ✅ 全面网络拦截（4个层次）
- ✅ 多种命令类型覆盖
- ✅ 6层检测绕过
- ✅ 完整的 Xposed 隐藏
- ✅ 交叉验证对抗
- ✅ 多维度调试绕过
- ✅ 模块化可配置架构
