package io.github.xalsace.qqbypass.hooks;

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

                    // Inject fake response
                    try {
                        Object channelManager = HookUtils.callStaticMethod(
                            HookUtils.findClass("com.tencent.mobileqq.channel.ChannelManager"), "getInstance");
                        HookUtils.callMethod(channelManager, "onNativeReceive",
                            command, new byte[0], 0L);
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
            Object cmdObj = HookUtils.callMethod(toServiceMsg, "getServiceCmd");
            String command = cmdObj == null ? null : cmdObj.toString();

            if (shouldBlock(command)) {
                // Type-safe block: only override the result for int/long/void returns.
                Class<?> returnType = HookUtils.getReturnType(chain);
                if (returnType == int.class) {
                    int seq = 0;
                    try {
                        Object seqObj = HookUtils.callMethod(toServiceMsg, "getRequestSsoSeq");
                        if (seqObj instanceof Number) seq = ((Number) seqObj).intValue();
                    } catch (Throwable ignored) { }
                    XposedEntry.log("Blocked MsfCore: " + command);
                    return seq;
                } else if (returnType == long.class) {
                    long seq = 0L;
                    try {
                        Object seqObj = HookUtils.callMethod(toServiceMsg, "getRequestSsoSeq");
                        if (seqObj instanceof Number) seq = ((Number) seqObj).longValue();
                    } catch (Throwable ignored) { }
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
        if (command == null) return false;

        for (String blockCmd : BLOCK_COMMANDS) {
            if (command.contains(blockCmd)) {
                return true;
            }
        }
        return false;
    }
}
