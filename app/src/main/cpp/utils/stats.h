#pragma once

/**
 * Native-layer service hooks implemented in native-bypass.cpp:
 *  - native_stats_bump: increment the shared interception counters that
 *    getHookStatisticsNative() reports to Java (previously they were dead
 *    zeros because hook_libc never touched them).
 *  - native_notify_java: fire the Native -> Java event channel
 *    (UnifiedHookCoordinator.onNativeDetection) when registered.
 *
 * Safe to call from any thread; both are no-ops before their init points.
 */
#ifdef __cplusplus
extern "C" {
#endif

void native_stats_bump(const char* kind);
void native_notify_java(const char* event, const char* data);

#ifdef __cplusplus
}
#endif
