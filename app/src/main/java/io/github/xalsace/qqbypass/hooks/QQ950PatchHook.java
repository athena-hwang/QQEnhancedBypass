package io.github.xalsace.qqbypass.hooks;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * QQ 9.3.50 detection/report completion hooks (modern libxposed API).
 *
 * Targets the real risk-control data sources the legacy hooks missed. Every
 * class/method was verified to exist in QQ 9.3.50's dex. Blocks are grouped
 * by return-type safety: Tier 1 (void, crash-safe) and Tier 2 (Object, NPE
 * caveat, independently toggleable). Everything is gated by classExists().
 */
public class QQ950PatchHook {

    public static void hook() {
        if (!HookConfig.ENABLE_QQ950_PATCH) return;

        XposedEntry.log("Initializing QQ 9.3.50 detection-point patch");

        // Tier 1: void-return, crash-safe backstops
        hookKickBackstop();
        hookMsfTelemetry();
        hookTuringWrapper();
        hookChannelReport();

        // Tier 2: object-return risk-detection blocks (type-safe, NPE-caveat)
        hookTuringRiskDetect();
        hookTuringDID();
    }

    // ==================== Tier 1: void-return, crash-safe ====================

    /**
     * Kick backstop: NTKickProcessor.b(...) : void clears login state on a server
     * kick. Blocking it prevents the forced logout.
     */
    private static void hookKickBackstop() {
        final String cls = "com.tencent.mobileqq.kick.NTKickProcessor";
        if (!HookUtils.classExists(cls)) {
            XposedEntry.log("[QQ950] NTKickProcessor not present, skip kick backstop");
            return;
        }
        HookUtils.hookAllMethods(cls, "b", chain -> {
            if (HookUtils.getReturnType(chain) != void.class) return chain.proceed();
            XposedEntry.log("[QQ950] blocked NTKickProcessor.b (kick suppressed)");
            return null;
        });
    }

    /**
     * MSF telemetry: all void, pure reporting. sendAllMsg is intentionally EXCLUDED.
     */
    private static void hookMsfTelemetry() {
        final String cls = "com.tencent.mobileqq.msf.core.MsfCore";
        if (!HookUtils.classExists(cls)) return;
        String[] reportMethods = {
            "doReportOnInitComplete", "reportMsfCoreInit",
            "tryReportJobAlive", "tryReportLoadCfgTempFile",
            "tryReportMSFAlive", "tryReportSoLoadUseTxlib"
        };
        for (String m : reportMethods) {
            HookUtils.hookAllMethods(cls, m, chain -> {
                if (HookUtils.getReturnType(chain) != void.class) return chain.proceed();
                return null;
            });
        }
    }

    /**
     * Turing switches: TuringWrapper.b()/c() : void. a() returns AtomicBoolean
     * (state), left untouched to avoid NPE.
     */
    private static void hookTuringWrapper() {
        final String cls = "com.tencent.mobileqq.dt.model.TuringWrapper";
        if (!HookUtils.classExists(cls)) return;
        for (String m : new String[]{"b", "c"}) {
            HookUtils.hookAllMethods(cls, m, chain -> {
                if (HookUtils.getReturnType(chain) != void.class) return chain.proceed();
                return null;
            });
        }
    }

    /**
     * ChannelManager.checkMethod() : void - the Java-side entry that arms the
     * report channel.
     */
    private static void hookChannelReport() {
        final String cls = "com.tencent.mobileqq.channel.ChannelManager";
        if (!HookUtils.classExists(cls)) return;
        HookUtils.hookAllMethods(cls, "checkMethod", chain -> {
            if (HookUtils.getReturnType(chain) != void.class) return chain.proceed();
            XposedEntry.log("[QQ950] blocked ChannelManager.checkMethod");
            return null;
        });
    }

    // ============ Tier 2: object-return risk detection (NPE-caveat) ============

    /**
     * TuringRiskService.reqRiskDetectV2(...) : RiskDetectResp - the core risk
     * detection call. Both the wxa and xq SDK variants.
     */
    private static void hookTuringRiskDetect() {
        if (!HookConfig.ENABLE_QQ950_RISK_BLOCK) return;
        String[] classes = {
            "com.tencent.tfd.sdk.wxa.TuringRiskService",
            "com.tencent.turingfd.sdk.xq.TuringRiskService"
        };
        for (final String cls : classes) {
            if (!HookUtils.classExists(cls)) continue;
            HookUtils.hookAllMethods(cls, "reqRiskDetectV2", chain -> {
                Class<?> rt = HookUtils.getReturnType(chain);
                if (rt != null && rt.isPrimitive() && rt != void.class) return chain.proceed();
                XposedEntry.log("[QQ950] blocked reqRiskDetectV2 @ " + cls);
                return null;
            });
        }
    }

    /**
     * TuringIDService.getTuringDID/getTuringDIDCached : ITuringDID (Object);
     * getTuringDIDAsync : void. The Turing device id is a fingerprint source.
     */
    private static void hookTuringDID() {
        if (!HookConfig.ENABLE_QQ950_RISK_BLOCK) return;
        String[] classes = {
            "com.tencent.tfd.sdk.wxa.TuringIDService",
            "com.tencent.turingfd.sdk.xq.TuringIDService"
        };
        for (final String cls : classes) {
            if (!HookUtils.classExists(cls)) continue;
            for (String m : new String[]{"getTuringDID", "getTuringDIDAsync", "getTuringDIDCached"}) {
                HookUtils.hookAllMethods(cls, m, chain -> {
                    Class<?> rt = HookUtils.getReturnType(chain);
                    if (rt != null && rt.isPrimitive() && rt != void.class) return chain.proceed();
                    return null;
                });
            }
        }
    }
}
