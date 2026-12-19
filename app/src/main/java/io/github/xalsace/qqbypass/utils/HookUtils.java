package io.github.xalsace.qqbypass.utils;

import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedInterface.Chain;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedInterface.Hooker;

import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * Utility class for common hook operations, built on the modern libxposed
 * (LSPosed) API ({@code io.github.libxposed.api}).
 */
public class HookUtils {

    private static final String TAG = "QQEnhancedBypass";

    private static XposedInterface ctx() {
        XposedInterface x = HookConfig.getXposed();
        if (x == null) {
            throw new IllegalStateException("HookConfig.init() has not been called yet");
        }
        return x;
    }

    // ------------------------------------------------------------------
    // Class lookup
    // ------------------------------------------------------------------

    public static Class<?> findClass(String className) throws ClassNotFoundException {
        ClassLoader cl = HookConfig.getClassLoader();
        if (cl == null) {
            return Class.forName(className);
        }
        return Class.forName(className, false, cl);
    }

    public static boolean classExists(String className) {
        try {
            findClass(className);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    // ------------------------------------------------------------------
    // Type-safety & command inspection helpers (pure Java, unit-testable)
    // ------------------------------------------------------------------

    /**
     * Return the declared return type of the hooked executable, or {@code null}
     * if the executable is a constructor or unavailable.
     */
    public static Class<?> getReturnType(Chain chain) {
        if (chain == null) return null;
        Member exec = chain.getExecutable();
        if (exec instanceof Method) {
            return ((Method) exec).getReturnType();
        }
        return null;
    }

    /**
     * Return a type-safe zero/empty/null default value for {@code returnType},
     * avoiding primitive-unboxing NullPointerException in hook interceptors.
     */
    public static Object defaultValueFor(Class<?> returnType) {
        if (returnType == null || !returnType.isPrimitive() || returnType == void.class) {
            return null;
        }
        if (returnType == boolean.class) return Boolean.FALSE;
        if (returnType == int.class) return 0;
        if (returnType == long.class) return 0L;
        if (returnType == short.class) return (short) 0;
        if (returnType == byte.class) return (byte) 0;
        if (returnType == char.class) return '\0';
        if (returnType == float.class) return 0f;
        if (returnType == double.class) return 0d;
        return null;
    }

    /**
     * Extract a single normalized command string from a {@code Runtime.exec} /
     * {@code ProcessBuilder} argument ({@code String}, {@code String[]}, or {@code List}).
     */
    public static String extractCommandString(Object arg) {
        if (arg == null) return "";
        if (arg instanceof String) {
            return (String) arg;
        }
        if (arg instanceof String[]) {
            String[] parts = (String[]) arg;
            StringBuilder sb = new StringBuilder();
            for (String part : parts) {
                if (part == null) continue;
                if (sb.length() > 0) sb.append(' ');
                sb.append(part);
            }
            return sb.toString();
        }
        if (arg instanceof List) {
            StringBuilder sb = new StringBuilder();
            for (Object part : (List<?>) arg) {
                if (part == null) continue;
                if (sb.length() > 0) sb.append(' ');
                sb.append(part);
            }
            return sb.toString();
        }
        return arg.toString();
    }

    /**
     * Zero-allocation case-insensitive substring check where {@code lowerNeedle}
     * MUST already be lowercase ASCII. Avoids allocating a temporary lowercased
     * copy of {@code haystack} on hot paths (stack traces, maps lines, paths).
     */
    public static boolean containsIgnoreCase(String haystack, String lowerNeedle) {
        if (haystack == null || lowerNeedle == null) return false;
        int nLen = lowerNeedle.length();
        int hLen = haystack.length();
        if (nLen == 0) return true;
        if (nLen > hLen) return false;

        char firstLower = lowerNeedle.charAt(0);
        char firstUpper = (firstLower >= 'a' && firstLower <= 'z')
            ? (char) (firstLower - 32) : firstLower;
        int max = hLen - nLen;

        for (int i = 0; i <= max; i++) {
            char c = haystack.charAt(i);
            if (c != firstLower && c != firstUpper) continue;

            int j = 1;
            while (j < nLen) {
                char hc = haystack.charAt(i + j);
                char nc = lowerNeedle.charAt(j);
                if (hc != nc) {
                    if (hc >= 'A' && hc <= 'Z') hc = (char) (hc + 32);
                    if (hc != nc) break;
                }
                j++;
            }
            if (j == nLen) return true;
        }
        return false;
    }

    /**
     * Return true when {@code command} is an unambiguous root/root-manager probe
     * (safe to neutralize). Matches standalone {@code su} tokens and known paths
     * rather than naive substring {@code "su"} (which falsely matches {@code dumpsys},
     * {@code result}, {@code surface}, etc.).
     */
    public static boolean isRootProbeCommand(String command) {
        if (command == null || command.isEmpty()) return false;
        String s = command.toLowerCase(Locale.ROOT);
        if (s.contains("magisk") || s.contains("supersu") || s.contains("superuser")
                || s.contains("busybox") || s.contains("ksud")
                || s.contains("which su") || s.contains("type su") || s.contains("command -v su")
                || s.contains("/system/bin/su") || s.contains("/system/xbin/su")
                || s.contains("/system/xbin/which") || s.contains("/sbin/su")
                || s.contains("/su/bin") || s.contains("/data/local/su")
                || (s.contains("mount") && s.contains("grep"))) {
            return true;
        }
        // Standalone "su" token delimited by whitespace/shell separators (not "sudo" or "dumpsys").
        int len = s.length();
        for (int i = 0; i <= len - 2; i++) {
            if (s.charAt(i) == 's' && s.charAt(i + 1) == 'u') {
                boolean leftOk = (i == 0) || isCmdSeparator(s.charAt(i - 1));
                boolean rightOk = (i + 2 == len) || isCmdSeparator(s.charAt(i + 2));
                if (leftOk && rightOk) return true;
            }
        }
        return false;
    }

    private static boolean isCmdSeparator(char c) {
        return Character.isWhitespace(c) || c == '"' || c == '\''
            || c == ';' || c == '|' || c == '&' || c == '/';
    }

    // ------------------------------------------------------------------
    // Hook a single method (by name, or by exact signature)
    // ------------------------------------------------------------------

    /** Hook the method named {@code methodName} declared on {@code clazz} or a superclass. */
    public static void hookMethod(Class<?> clazz, String methodName, Hooker hooker) {
        try {
            hookSingleByName(clazz, methodName, hooker, ExceptionMode.DEFAULT);
            log("Hooked: " + clazz.getName() + "." + methodName);
        } catch (Throwable t) {
            log("Failed to hook: " + clazz.getName() + "." + methodName + " - " + t.getMessage());
        }
    }

    /** Hook the method named {@code methodName} on the class resolved by name. */
    public static void hookMethod(String className, String methodName, Hooker hooker) {
        try {
            Class<?> clazz = findClass(className);
            hookSingleByName(clazz, methodName, hooker, ExceptionMode.DEFAULT);
            log("Hooked: " + className + "." + methodName);
        } catch (Throwable t) {
            log("Failed to hook: " + className + "." + methodName + " - " + t.getMessage());
        }
    }

    /** Hook the exact method signature {@code methodName(parameterTypes)}. */
    public static void hookMethod(Class<?> clazz, String methodName, Class<?>[] parameterTypes, Hooker hooker) {
        try {
            hookSingleExact(clazz, methodName, parameterTypes, hooker, ExceptionMode.DEFAULT);
            log("Hooked: " + clazz.getName() + "." + methodName);
        } catch (Throwable t) {
            log("Failed to hook: " + clazz.getName() + "." + methodName + " - " + t.getMessage());
        }
    }

    /** Hook the exact method signature on the class resolved by name. */
    public static void hookMethod(String className, String methodName, Class<?>[] parameterTypes, Hooker hooker) {
        try {
            Class<?> clazz = findClass(className);
            hookSingleExact(clazz, methodName, parameterTypes, hooker, ExceptionMode.DEFAULT);
            log("Hooked: " + className + "." + methodName);
        } catch (Throwable t) {
            log("Failed to hook: " + className + "." + methodName + " - " + t.getMessage());
        }
    }

    /** Hook a single method by name with an explicit exception mode. */
    public static void hookMethod(Class<?> clazz, String methodName, ExceptionMode mode, Hooker hooker) {
        try {
            hookSingleByName(clazz, methodName, hooker, mode);
            log("Hooked: " + clazz.getName() + "." + methodName);
        } catch (Throwable t) {
            log("Failed to hook: " + clazz.getName() + "." + methodName + " - " + t.getMessage());
        }
    }

    // ------------------------------------------------------------------
    // Hook all methods with a given name (legacy XposedBridge.hookAllMethods)
    // ------------------------------------------------------------------

    public static void hookAllMethods(String className, String methodName, Hooker hooker) {
        hookAllMethods(className, methodName, ExceptionMode.DEFAULT, hooker);
    }

    public static void hookAllMethods(String className, String methodName, ExceptionMode mode, Hooker hooker) {
        try {
            Class<?> clazz = findClass(className);
            int n = hookAllMethods(clazz, methodName, mode, hooker);
            if (n > 0) {
                log("Hooked all methods (" + n + "): " + className + "." + methodName);
            } else {
                log("No concrete methods found for: " + className + "." + methodName);
            }
        } catch (Throwable t) {
            log("Failed to hook all methods: " + className + "." + methodName + " - " + t.getMessage());
        }
    }

    /**
     * Hooks every concrete method named {@code methodName} declared on {@code clazz}
     * and its superclasses (including overrides), mirroring the legacy behaviour.
     *
     * @return the number of methods successfully hooked
     */
    public static int hookAllMethods(Class<?> clazz, String methodName, ExceptionMode mode, Hooker hooker) {
        int count = 0;
        for (Method m : getMethodsByName(clazz, methodName)) {
            try {
                ctx().hook(m).setExceptionMode(mode).intercept(hooker);
                count++;
            } catch (Throwable t) {
                log("Failed to hook " + clazz.getName() + "." + methodName + ": " + t.getMessage());
            }
        }
        return count;
    }

    // ------------------------------------------------------------------
    // Hook a resolved Member (e.g. from DexKit MethodData.getMethodInstance)
    // ------------------------------------------------------------------

    /**
     * Hook a resolved {@link Member}, typically obtained from a
     * DexKit {@code MethodData.getMethodInstance(classLoader)} lookup. Supports
     * methods (with exception mode) and constructors.
     */
    public static void hookMember(Member member, Hooker hooker) {
        hookMember(member, ExceptionMode.DEFAULT, hooker);
    }

    public static void hookMember(Member member, ExceptionMode mode, Hooker hooker) {
        try {
            if (member instanceof Method) {
                Method m = (Method) member;
                if (Modifier.isAbstract(m.getModifiers())) {
                    log("Skipping abstract method: " + m);
                    return;
                }
                ctx().hook(m).setExceptionMode(mode).intercept(hooker);
            } else if (member instanceof Constructor) {
                ctx().hook((Constructor<?>) member).intercept(hooker);
            } else {
                throw new IllegalArgumentException("Not a method or constructor: " + member);
            }
            log("Hooked member: " + member);
        } catch (Throwable t) {
            log("Failed to hook member: " + member + " - " + t.getMessage());
        }
    }

    // ------------------------------------------------------------------
    // Hook a constructor (legacy XposedHelpers.findAndHookConstructor)
    // ------------------------------------------------------------------

    public static void hookConstructor(String className, Hooker hooker) {
        try {
            Class<?> clazz = findClass(className);
            Constructor<?> ctor = findConstructorByName(clazz);
            ctx().hook(ctor).intercept(hooker);
            log("Hooked constructor: " + className);
        } catch (Throwable t) {
            log("Failed to hook constructor: " + className + " - " + t.getMessage());
        }
    }

    public static void hookConstructor(String className, Class<?>[] parameterTypes, Hooker hooker) {
        try {
            Class<?> clazz = findClass(className);
            Constructor<?> ctor = clazz.getDeclaredConstructor(parameterTypes);
            ctor.setAccessible(true);
            ctx().hook(ctor).intercept(hooker);
            log("Hooked constructor: " + className);
        } catch (Throwable t) {
            log("Failed to hook constructor: " + className + " - " + t.getMessage());
        }
    }

    // ------------------------------------------------------------------
    // Reflection helpers (legacy XposedHelpers.callXxx / getObjectField)
    // ------------------------------------------------------------------

    public static Object callStaticMethod(Class<?> clazz, String methodName, Object... args) throws Exception {
        Method m = findMethodByArgs(clazz, methodName, args);
        m.setAccessible(true);
        return m.invoke(null, args);
    }

    public static Object callMethod(Object obj, String methodName, Object... args) throws Exception {
        if (obj == null) {
            throw new NullPointerException("Target object is null for method: " + methodName);
        }
        Method m = findMethodByArgs(obj.getClass(), methodName, args);
        m.setAccessible(true);
        return m.invoke(obj, args);
    }

    public static Object getObjectField(Object obj, String fieldName) throws Exception {
        if (obj == null) {
            throw new NullPointerException("Target object is null for field: " + fieldName);
        }
        Field f = findField(obj.getClass(), fieldName);
        f.setAccessible(true);
        return f.get(obj);
    }

    // ------------------------------------------------------------------
    // Internal lookup helpers
    // ------------------------------------------------------------------

    private static void hookSingleByName(Class<?> clazz, String methodName, Hooker hooker, ExceptionMode mode) throws Exception {
        Method m = findMethodByName(clazz, methodName);
        if (m == null) {
            throw new NoSuchMethodException(clazz.getName() + "." + methodName);
        }
        ctx().hook(m).setExceptionMode(mode).intercept(hooker);
    }

    private static void hookSingleExact(Class<?> clazz, String methodName, Class<?>[] types, Hooker hooker, ExceptionMode mode) throws Exception {
        Method m = findMethodExact(clazz, methodName, types);
        if (m == null) {
            throw new NoSuchMethodException(clazz.getName() + "." + methodName + " " + java.util.Arrays.toString(types));
        }
        ctx().hook(m).setExceptionMode(mode).intercept(hooker);
    }

    /**
     * First concrete declared method with the given name, walking up to (and
     * including) Object. When the nearest declaring class exposes more than one
     * concrete overload of that name, the choice is ambiguous: log a warning and
     * return the first so callers that care can switch to the exact-signature
     * {@code hookMethod(clazz, name, parameterTypes, hooker)} overload.
     */
    private static Method findMethodByName(Class<?> clazz, String methodName) {
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            Method first = null;
            int matches = 0;
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(methodName) && !Modifier.isAbstract(m.getModifiers())) {
                    if (first == null) {
                        first = m;
                        first.setAccessible(true);
                    }
                    matches++;
                }
            }
            if (first != null) {
                if (matches > 1) {
                    Log.w(TAG, "Ambiguous by-name hook: " + c.getName() + "." + methodName
                        + " has " + matches + " concrete overloads; hooking the first. "
                        + "Use the exact-signature hookMethod(...) to disambiguate.");
                }
                return first;
            }
        }
        return null;
    }

    /** Concrete declared method with the given name + exact parameter types, walking the hierarchy. */
    private static Method findMethodExact(Class<?> clazz, String methodName, Class<?>[] types) {
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            try {
                Method m = c.getDeclaredMethod(methodName, types);
                if (!Modifier.isAbstract(m.getModifiers())) {
                    m.setAccessible(true);
                    return m;
                }
            } catch (NoSuchMethodException ignored) {
            }
        }
        return null;
    }

    /** All concrete declared methods with the given name across the hierarchy (incl. overrides). */
    private static List<Method> getMethodsByName(Class<?> clazz, String methodName) {
        List<Method> result = new ArrayList<>();
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(methodName) && !Modifier.isAbstract(m.getModifiers())) {
                    m.setAccessible(true);
                    result.add(m);
                }
            }
        }
        return result;
    }

    private static Constructor<?> findConstructorByName(Class<?> clazz) throws NoSuchMethodException {
        Constructor<?>[] ctors = clazz.getDeclaredConstructors();
        if (ctors.length == 0) {
            throw new NoSuchMethodException(clazz.getName());
        }
        ctors[0].setAccessible(true);
        return ctors[0];
    }

    private static Method findMethodByArgs(Class<?> clazz, String methodName, Object[] args) throws NoSuchMethodException {
        int count = (args == null) ? 0 : args.length;
        Method fallback = null;
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (!m.getName().equals(methodName)) continue;
                if (m.getParameterTypes().length != count) continue;
                if (matchesArgs(m.getParameterTypes(), args)) return m;
                if (fallback == null) fallback = m;
            }
        }
        if (fallback != null) return fallback;
        throw new NoSuchMethodException(clazz.getName() + "." + methodName);
    }

    private static boolean matchesArgs(Class<?>[] paramTypes, Object[] args) {
        for (int i = 0; i < paramTypes.length; i++) {
            Object a = args[i];
            if (a == null) continue;
            Class<?> p = paramTypes[i];
            if (p.isPrimitive()) p = wrap(p);
            if (!p.isAssignableFrom(a.getClass())) return false;
        }
        return true;
    }

    private static Class<?> wrap(Class<?> p) {
        if (p == int.class) return Integer.class;
        if (p == long.class) return Long.class;
        if (p == boolean.class) return Boolean.class;
        if (p == byte.class) return Byte.class;
        if (p == short.class) return Short.class;
        if (p == char.class) return Character.class;
        if (p == float.class) return Float.class;
        if (p == double.class) return Double.class;
        return p;
    }

    private static Field findField(Class<?> clazz, String fieldName) throws NoSuchFieldException {
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            try {
                return c.getDeclaredField(fieldName);
            } catch (NoSuchFieldException ignored) {
            }
        }
        throw new NoSuchFieldException(clazz.getName() + "." + fieldName);
    }

    public static void log(String message) {
        if (HookConfig.VERBOSE_LOGGING) {
            Log.i(TAG, message);
        }
    }
}
