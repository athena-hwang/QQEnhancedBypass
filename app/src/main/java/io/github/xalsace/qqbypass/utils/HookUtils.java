package io.github.xalsace.qqbypass.utils;

import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedInterface.Hooker;

import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * Utility class for common hook operations, built on the modern libxposed
 * (LSPosed) API ({@code io.github.libxposed.api}).
 *
 * <p>This replaces the legacy {@code de.robv.android.xposed} helpers
 * (XposedHelpers / XposedBridge / XC_MethodHook). Hook callbacks are now
 * {@link Hooker} interceptors that receive a {@code Chain} instead of the
 * old before/after {@code XC_MethodHook} model:</p>
 *
 * <ul>
 *   <li>legacy {@code beforeHookedMethod} + {@code setResult(x)}
 *       -> {@code chain -> { ...; return x; }} (skip the original)</li>
 *   <li>legacy {@code afterHookedMethod}
 *       -> {@code chain -> { Object r = chain.proceed(); ...; return r; }}</li>
 *   <li>legacy {@code param.setResult(x)} -> {@code return x}</li>
 *   <li>legacy {@code param.args} -> {@code chain.getArgs()}</li>
 *   <li>legacy {@code param.thisObject} -> {@code chain.getThisObject()}</li>
 *   <li>legacy {@code param.method} -> {@code chain.getExecutable()}</li>
 * </ul>
 */
public class HookUtils {

    private static final String TAG = "QQEnhancedBypass";

    private static XposedInterface ctx() {
        return HookConfig.getXposed();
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
            log("Hooked all methods (" + n + "): " + className + "." + methodName);
        } catch (Throwable t) {
            log("Failed to hook all methods: " + className + "." + methodName + " - " + t.getMessage());
        }
    }

    /**
     * Hooks every method named {@code methodName} declared on {@code clazz} and its
     * superclasses (including overrides), mirroring the legacy behaviour.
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
     * Hook a resolved {@link java.lang.reflect.Member}, typically obtained from a
     * DexKit {@code MethodData.getMethodInstance(classLoader)} lookup. Supports
     * methods (with exception mode) and constructors.
     */
    public static void hookMember(java.lang.reflect.Member member, Hooker hooker) {
        hookMember(member, ExceptionMode.DEFAULT, hooker);
    }

    public static void hookMember(java.lang.reflect.Member member, ExceptionMode mode, Hooker hooker) {
        try {
            if (member instanceof Method) {
                ctx().hook((Method) member).setExceptionMode(mode).intercept(hooker);
            } else if (member instanceof Constructor) {
                ctx().hook((Constructor) member).intercept(hooker);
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
        Method m = findMethodByArgs(obj.getClass(), methodName, args);
        m.setAccessible(true);
        return m.invoke(obj, args);
    }

    public static Object getObjectField(Object obj, String fieldName) throws Exception {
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

    /** First declared method with the given name, walking up to (and including) Object. */
    private static Method findMethodByName(Class<?> clazz, String methodName) {
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(methodName)) {
                    m.setAccessible(true);
                    return m;
                }
            }
        }
        return null;
    }

    /** Declared method with the given name + exact parameter types, walking the hierarchy. */
    private static Method findMethodExact(Class<?> clazz, String methodName, Class<?>[] types) {
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            try {
                Method m = c.getDeclaredMethod(methodName, types);
                m.setAccessible(true);
                return m;
            } catch (NoSuchMethodException ignored) {
            }
        }
        return null;
    }

    /** All declared methods with the given name across the hierarchy (incl. overrides). */
    private static List<Method> getMethodsByName(Class<?> clazz, String methodName) {
        List<Method> result = new ArrayList<>();
        for (Class<?> c = clazz; c != null; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getName().equals(methodName)) {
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
