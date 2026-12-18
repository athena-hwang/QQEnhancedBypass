package io.github.xalsace.qqbypass.hooks;

import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Runtime Monitor Bypass (modern libxposed API).
 *
 * Observes Pandora RuntimeMonitor command execution and neutralizes
 * ProcessBuilder root probes (the universal choke point for `type su`).
 */
public class RuntimeMonitorHook {

    private static final String[] MONITORED_COMMANDS = {
        "ip", "pm", "getprop", "sh", "/system/bin/sh",
        "ps", "cat", "mount", "which", "su"
    };

    public static void hook() {
        if (!HookConfig.ENABLE_RUNTIME_BYPASS) return;

        XposedEntry.log("Initializing Runtime Monitor Bypass");

        hookPandoraRuntimeMonitor();
        hookCommandProcessors();
        hookProcessBuilder();
    }

    private static void hookPandoraRuntimeMonitor() {
        // RuntimeMonitor has exec (overloads) + execute. exec() delegates to
        // Runtime.exec (already hooked at framework level), so we OBSERVE only.
        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor", "exec", chain -> {
            logCommandArgs("RuntimeMonitor.exec", chain.getArgs().toArray());
            return chain.proceed();
        });

        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor", "execute", chain -> {
            logCommandArgs("RuntimeMonitor.execute", chain.getArgs().toArray());
            return chain.proceed();
        });
    }

    private static void hookCommandProcessors() {
        // The RuntimeMonitor$XxxProcessor classes implement transform() (no process()).
        // transform() returns processed output QQ consumes, so OBSERVE only.
        String[] processors = {
            "com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor$IPProcessor",
            "com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor$PackageManagerProcessor",
            "com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor$PropProcessor"
        };
        for (String processor : processors) {
            final String shortName = processor.substring(processor.lastIndexOf('$') + 1);
            HookUtils.hookAllMethods(processor, "transform", chain -> {
                logCommandArgs(shortName + ".transform", chain.getArgs().toArray());
                return chain.proceed();
            });
        }
    }

    private static void logCommandArgs(String tag, Object[] args) {
        if (args == null) return;
        for (Object arg : args) {
            if (arg == null) continue;
            String s;
            if (arg instanceof String[]) {
                s = java.util.Arrays.toString((String[]) arg);
            } else {
                s = arg.toString();
            }
            if (isMonitoredCommand(s)) {
                XposedEntry.log(tag + " observed monitored command: " + s);
            }
        }
    }

    private static void hookProcessBuilder() {
        // ProcessBuilder.start() is the UNIVERSAL choke point for command execution.
        // Root probes (`type su`, `which su`) are neutralized in place to a harmless
        // no-op that yields empty stdout + non-zero exit (su not found on unrooted).
        HookUtils.hookMethod(ProcessBuilder.class, "start", chain -> {
            ProcessBuilder pb = (ProcessBuilder) chain.getThisObject();
            List<String> command = pb.command();
            if (command == null || command.isEmpty()) return chain.proceed();

            String joined = joinCommand(command);

            if (isRootProbe(joined)) {
                pb.command("/system/bin/sh", "-c", "exit 1");
                XposedEntry.log("Neutralized ProcessBuilder root probe: " + joined);
            } else if (isMonitoredCommand(joined)) {
                XposedEntry.log("ProcessBuilder command intercepted: " + joined);
            }
            return chain.proceed();
        });
    }

    private static String joinCommand(List<String> command) {
        StringBuilder sb = new StringBuilder();
        for (String part : command) {
            if (part == null) continue;
            if (sb.length() > 0) sb.append(' ');
            sb.append(part);
        }
        return sb.toString();
    }

    /**
     * Unambiguous root / root-manager probes that are safe to neutralize.
     */
    private static boolean isRootProbe(String joined) {
        if (joined == null) return false;
        String s = joined.toLowerCase();
        if (s.contains("magisk") || s.contains("supersu") || s.contains("superuser")
                || s.contains("busybox") || s.contains("ksud")
                || s.contains("which su") || s.contains("type su") || s.contains("command -v su")
                || s.contains("/system/bin/su") || s.contains("/system/xbin/su")
                || s.contains("/sbin/su") || s.contains("/su/bin")
                || s.contains("/data/local/su")) {
            return true;
        }
        // standalone "su" token (matches `su`, `type su`, `sh -c su`; not `sudo`)
        for (String tok : s.split("\\s+")) {
            if (tok.equals("su")) return true;
        }
        return false;
    }

    private static boolean isMonitoredCommand(String command) {
        if (command == null) return false;

        for (String monitored : MONITORED_COMMANDS) {
            if (command.contains(monitored)) {
                return true;
            }
        }
        return false;
    }
}
