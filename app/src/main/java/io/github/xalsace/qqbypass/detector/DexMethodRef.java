package io.github.xalsace.qqbypass.detector;

import java.lang.reflect.Constructor;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;

/**
 * Lightweight, serializable reference to a DEX method or constructor parsed from
 * a standard DEX descriptor (e.g. {@code Lcom/example/Foo;->bar(Ljava/lang/String;[I)Z}).
 *
 * <p>Allows persisting DexKit scan results to a tiny disk cache keyed by the
 * target APK's path, size, and mtime so subsequent launches resolve target
 * {@link Member}s directly via reflection in &lt;5 ms without loading
 * {@code libdexkit.so} or re-parsing the ~390 MB APK.</p>
 */
public final class DexMethodRef {

    public final String descriptor;
    public final String className;
    public final String methodName;
    public final String[] paramClassNames;

    private DexMethodRef(String descriptor, String className, String methodName, String[] paramClassNames) {
        this.descriptor = descriptor;
        this.className = className;
        this.methodName = methodName;
        this.paramClassNames = paramClassNames;
    }

    /**
     * Parse a DEX method descriptor such as
     * {@code Lcom/tencent/foo/Bar;->baz(Ljava/lang/String;I[B)V}.
     * Returns {@code null} if malformed.
     */
    public static DexMethodRef parse(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) return null;

        int arrow = descriptor.indexOf("->");
        if (arrow <= 2 || descriptor.charAt(0) != 'L' || descriptor.charAt(arrow - 1) != ';') {
            return null;
        }
        int lparen = descriptor.indexOf('(', arrow + 2);
        int rparen = descriptor.indexOf(')', lparen + 1);
        if (lparen <= arrow + 2 || rparen < lparen) {
            return null;
        }

        String className = descriptor.substring(1, arrow - 1).replace('/', '.');
        String methodName = descriptor.substring(arrow + 2, lparen);
        String paramsSpec = descriptor.substring(lparen + 1, rparen);

        String[] params = parseParamTypes(paramsSpec);
        if (params == null) return null;

        return new DexMethodRef(descriptor, className, methodName, params);
    }

    /**
     * Resolve this descriptor to a concrete {@link Method} or {@link Constructor}
     * using {@code classLoader}. Returns {@code null} if the class or signature
     * cannot be resolved.
     */
    public Member resolve(ClassLoader classLoader) {
        try {
            Class<?> clazz = loadClass(className, classLoader);
            Class<?>[] paramTypes = new Class<?>[paramClassNames.length];
            for (int i = 0; i < paramClassNames.length; i++) {
                paramTypes[i] = loadType(paramClassNames[i], classLoader);
            }

            if ("<init>".equals(methodName)) {
                Constructor<?> ctor = clazz.getDeclaredConstructor(paramTypes);
                ctor.setAccessible(true);
                return ctor;
            }
            if ("<clinit>".equals(methodName)) {
                return null;
            }
            Method method = clazz.getDeclaredMethod(methodName, paramTypes);
            method.setAccessible(true);
            return method;
        } catch (Throwable t) {
            return null;
        }
    }

    private static Class<?> loadClass(String name, ClassLoader cl) throws ClassNotFoundException {
        return cl != null ? Class.forName(name, false, cl) : Class.forName(name);
    }

    private static Class<?> loadType(String typeName, ClassLoader cl) throws ClassNotFoundException {
        switch (typeName) {
            case "boolean": return boolean.class;
            case "byte":    return byte.class;
            case "char":    return char.class;
            case "short":   return short.class;
            case "int":     return int.class;
            case "long":    return long.class;
            case "float":   return float.class;
            case "double":  return double.class;
            case "void":    return void.class;
            default:        return loadClass(typeName, cl);
        }
    }

    private static String[] parseParamTypes(String spec) {
        if (spec.isEmpty()) return new String[0];
        List<String> out = new ArrayList<>(4);
        int i = 0;
        int len = spec.length();
        while (i < len) {
            int arrayDims = 0;
            while (i < len && spec.charAt(i) == '[') {
                arrayDims++;
                i++;
            }
            if (i >= len) return null;

            char c = spec.charAt(i);
            if (c == 'L') {
                int semi = spec.indexOf(';', i + 1);
                if (semi < 0) return null;
                if (arrayDims > 0) {
                    // JVM Class.forName array binary name: "[Ljava.lang.String;"
                    out.add(spec.substring(i - arrayDims, semi + 1).replace('/', '.'));
                } else {
                    out.add(spec.substring(i + 1, semi).replace('/', '.'));
                }
                i = semi + 1;
            } else {
                String primitive = primitiveName(c);
                if (primitive == null) return null;
                if (arrayDims > 0) {
                    // JVM Class.forName primitive array binary name: "[I", "[[B"
                    out.add(spec.substring(i - arrayDims, i + 1));
                } else {
                    out.add(primitive);
                }
                i++;
            }
        }
        return out.toArray(new String[0]);
    }

    private static String primitiveName(char desc) {
        switch (desc) {
            case 'Z': return "boolean";
            case 'B': return "byte";
            case 'C': return "char";
            case 'S': return "short";
            case 'I': return "int";
            case 'J': return "long";
            case 'F': return "float";
            case 'D': return "double";
            case 'V': return "void";
            default:  return null;
        }
    }
}
