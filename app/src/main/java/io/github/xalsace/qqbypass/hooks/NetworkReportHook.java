package io.github.xalsace.qqbypass.hooks;

import java.lang.reflect.Method;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Network Report Interception Hook (modern libxposed API).
 *
 * Intercepts and blocks security-related reporting to Tencent servers:
 * trpc.o3.report.*, trpc.o3.mobile_security.*, TuringFD risk detection,
 * Wlogin device fingerprint.
 */
public class NetworkReportHook {

    // Only pure telemetry/report commands. Login-critical commands
    // (wtlogin.*, turing, DeviceTokenV3) are intentionally NOT blocked.
    private static final String[] BLOCK_COMMANDS = {
        "trpc.o3.report",
        "trpc.o3.mobile_security",
        "trpc.ilive_cdn.report",
        "OidbSvc.0xd79"  // Device report
    };

    // Cached reflection Method handles to avoid scanning getDeclaredMethods()
    // on every single network packet sent by QQ.
    private static volatile Class<?> cachedMsgClass;
    private static volatile Method cachedGetServiceCmd;
    private static volatile Method cachedGetRequestSsoSeq;
    private static volatile Method cachedChannelMgrGetInstance;
    private static volatile Method cachedChannelMgrOnReceive;

    public static void hook() {
        if (!HookConfig.ENABLE_NETWORK_INTERCEPT) return;

        XposedEntry.log("Initializing Network Report Hook");

        hookChannelProxyExt();
        hookMsfCore();
        hookTuringFD();
        hookWlogin();
    }

    private static void hookChannelProxyExt() {
        // Verified against QQ 9.5.0 (build 44475): sendMessage/sendMessageInner are
        // declared on ChannelProxyExt. "send" is absent there and on superclass
        // ChannelProxy in 9.5.0 - kept for cross-version compatibility; the hook
        // simply no-ops when the method is not declared.
        String[] methodNames = {"sendMessage", "sendMessageInner", "send"};

        for (String methodName : methodNames) {
            HookUtils.hookAllMethods("com.tencent.mobileqq.channel.ChannelProxyExt", methodName, chain -> {
                List<Object> args = chain.getArgs();
                if (args.isEmpty() || !(args.get(0) instanceof String)) return chain.proceed();

                String command = (String) args.get(0);
                if (shouldBlock(command)) {
                    // Only override the return value if type-safe. Returning null for a
                    // primitive-returning method would trigger an unbox crash.
                    Class<?> returnType = HookUtils.getReturnType(chain);
                    if (returnType != null && returnType.isPrimitive() && returnType != void.class) {
                        XposedEntry.log("ChannelProxyExt (not blocked, primitive return "
                            + returnType.getName() + "): " + command);
                        return chain.proceed();
                    }

                    XposedEntry.log("Blocked ChannelProxyExt: " + command);

                    // Inject fake response using cached reflection handles
                    try {
                        Method getInst = cachedChannelMgrGetInstance;
                        Method onRecv = cachedChannelMgrOnReceive;
                        if (getInst == null || onRecv == null) {
                            Class<?> mgrCls = HookUtils.findClass("com.tencent.mobileqq.channel.ChannelManager");
                            getInst = mgrCls.getMethod("getInstance");
                            onRecv = mgrCls.getMethod("onNativeReceive", String.class, byte[].class, long.class);
                            cachedChannelMgrGetInstance = getInst;
                            cachedChannelMgrOnReceive = onRecv;
                        }
                        Object channelManager = getInst.invoke(null);
                        if (channelManager != null) {
                            onRecv.invoke(channelManager, command, new byte[0], 0L);
                        }
                    } catch (Throwable t) {
                        // Ignore if injection fails
                    }

                    return null;
                }
                return chain.proceed();
            });
        }
    }

    private static void hookMsfCore() {
        // Real path (QQ 9.3.50): com.tencent.mobileqq.msf.core.MsfCore
        HookUtils.hookAllMethods("com.tencent.mobileqq.msf.core.MsfCore", "sendSsoMsg", chain -> {
            List<Object> args = chain.getArgs();
            if (args.isEmpty() || args.get(0) == null) return chain.proceed();

            Object toServiceMsg = args.get(0);
            String command = getServiceCmdFast(toServiceMsg);

            if (shouldBlock(command)) {
                // Type-safe block: only override the result for int/long/void returns.
                Class<?> returnType = HookUtils.getReturnType(chain);
                if (returnType == int.class) {
                    int seq = getRequestSsoSeqFast(toServiceMsg);
                    XposedEntry.log("Blocked MsfCore: " + command);
                    return seq;
                } else if (returnType == long.class) {
                    long seq = getRequestSsoSeqFast(toServiceMsg);
                    XposedEntry.log("Blocked MsfCore: " + command);
                    return seq;
                } else if (returnType == void.class) {
                    XposedEntry.log("Blocked MsfCore: " + command);
                    return null;
                } else {
                    XposedEntry.log("MsfCore (not blocked, return type "
                        + (returnType != null ? returnType.getName() : "unknown") + "): " + command);
                    return chain.proceed();
                }
            }
            return chain.proceed();
        });
    }

    private static String getServiceCmdFast(Object toServiceMsg) {
        try {
            Class<?> cls = toServiceMsg.getClass();
            Method m = cachedGetServiceCmd;
            if (m == null || cachedMsgClass != cls) {
                m = cls.getMethod("getServiceCmd");
                m.setAccessible(true);
                cachedGetServiceCmd = m;
                cachedGetRequestSsoSeq = null;
                cachedMsgClass = cls;
            }
            Object cmdObj = m.invoke(toServiceMsg);
            return cmdObj instanceof String ? (String) cmdObj : (cmdObj != null ? cmdObj.toString() : null);
        } catch (Throwable t) {
            return null;
        }
    }

    private static int getRequestSsoSeqFast(Object toServiceMsg) {
        try {
            Class<?> cls = toServiceMsg.getClass();
            Method m = cachedGetRequestSsoSeq;
            if (m == null || cachedMsgClass != cls) {
                m = cls.getMethod("getRequestSsoSeq");
                m.setAccessible(true);
                cachedGetRequestSsoSeq = m;
            }
            Object seqObj = m.invoke(toServiceMsg);
            return seqObj instanceof Number ? ((Number) seqObj).intValue() : 0;
        } catch (Throwable t) {
            return 0;
        }
    }

    private static void hookTuringFD() {
        // Verified against QQ 9.5.0 (build 44475): Pomegranate.a and oqKCa.a are
        // present. Blueberry is constructor-only in 9.5.0 - kept for older/newer
        // versions; hookAllMethods no-ops when method "a" is not declared.
        String[] turingClasses = {
            "com.tencent.turingfd.sdk.xq.Pomegranate",
            "com.tencent.turingfd.sdk.xq.Blueberry",
            "com.tencent.turingcam.oqKCa"
        };

        for (String className : turingClasses) {
            // Return-type-safe block across all overloads of "a" (avoids primitive unbox NPE).
            HookUtils.hookAllMethods(className, "a", chain ->
                HookUtils.defaultValueFor(HookUtils.getReturnType(chain)));
        }
    }

    private static void hookWlogin() {
        HookUtils.hookAllMethods("oicq.wlogin_sdk.request.w", "h", chain -> {
            Object result = chain.proceed();
            XposedEntry.logVerbose("Intercepted Wlogin device fingerprint");
            return result;
        });
    }

    private static boolean shouldBlock(String command) {
        if (command == null || command.length() < 13) return false;
        char c0 = command.charAt(0);
        if (c0 == 't' && command.startsWith("trpc.")) {
            return command.startsWith("trpc.o3.report")
                || command.startsWith("trpc.o3.mobile_security")
                || command.startsWith("trpc.ilive_cdn.report");
        }
        if (c0 == 'O' && command.startsWith("OidbSvc.")) {
            return command.startsWith("OidbSvc.0xd79");
        }
        for (String blockCmd : BLOCK_COMMANDS) {
            if (command.contains(blockCmd)) {
                return true;
            }
        }
        return false;
    }
}
