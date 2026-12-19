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

        if (HookConfig.VERBOSE_LOGGING) {
            hookPandoraRuntimeMonitor();
            hookCommandProcessors();
        }
        hookProcessBuilder();
    }

    private static void hookPandoraRuntimeMonitor() {
        // RuntimeMonitor has exec (overloads) + execute. exec() delegates to
        // Runtime.exec (already hooked at framework level), so we OBSERVE only.
        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor", "exec", chain -> {
            logCommandArgs("RuntimeMonitor.exec", chain.getArgs());
            return chain.proceed();
        });

        HookUtils.hookAllMethods("com.tencent.qmethod.pandoraex.monitor.RuntimeMonitor", "execute", chain -> {
            logCommandArgs("RuntimeMonitor.execute", chain.getArgs());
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
                logCommandArgs(shortName + ".transform", chain.getArgs());
                return chain.proceed();
            });
        }
    }

    private static void logCommandArgs(String tag, List<Object> args) {
        if (!HookConfig.VERBOSE_LOGGING || args == null || args.isEmpty()) return;
        for (Object arg : args) {
            if (arg == null) continue;
            String s = HookUtils.extractCommandString(arg);
            if (isMonitoredCommand(s)) {
                XposedEntry.logVerbose(tag + " observed monitored command: " + s);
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

            String joined = HookUtils.extractCommandString(command);

            if (HookUtils.isRootProbeCommand(joined)) {
                pb.command("/system/bin/sh", "-c", "exit 1");
                XposedEntry.log("Neutralized ProcessBuilder root probe: " + joined);
            } else if (HookConfig.VERBOSE_LOGGING && isMonitoredCommand(joined)) {
                XposedEntry.logVerbose("ProcessBuilder command intercepted: " + joined);
            }
            return chain.proceed();
        });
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
