package com.artex.verifier.agent;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

/**
 * VerifierProbe records sink hits emitted by the instrumented JDK classes.
 *
 * <p>Protocol: the agent writes one JSON object per line to the file named by
 * the {@code VERIFIER_TRACE_FILE} environment variable (JSONL). ARTEX reads
 * that file after the run and correlates entries with the injected token.
 */
public final class VerifierProbe {

    // High cap: large apps (OWASP Benchmark war deploy noise ~45-60k) must
    // still leave room for replay-time sink traces after boot. Tune per run
    // via the VERIFIER_MAX_TRACES env var; the default 250000 keeps the trace
    // file ~250MB worst case, comfortably inside the 512MB tmpfs and the
    // daemon's read cap.
    private static final int MAX_TRACES = maxTracesFromEnv();
    private static final int MAX_PARAM_LEN = 2048;

    private static int maxTracesFromEnv() {
        String v = System.getenv("VERIFIER_MAX_TRACES");
        if (v != null && !v.isEmpty()) {
            try {
                int n = Integer.parseInt(v.trim());
                if (n > 0) {
                    return n;
                }
            } catch (NumberFormatException ignored) {
                // fall through to the default
            }
        }
        return 250000;
    }
    private static int traceCount = 0;
    private static Path traceFile;
    private static boolean initDone = false;

    private VerifierProbe() {}

    /**
     * Classloader / JDK-internal frames whose sink hits are startup noise
     * (fat-jar class scanning, tz data loading), not application data flow.
     */
    private static final String[] NOISE_MARKERS = {
        "LaunchedURLClassLoader", "URLClassLoader", "sun.misc.URLClassPath",
        "sun.util.calendar.ZoneInfo", "java.util.TimeZone",
    };

    private static boolean isNoise(StackTraceElement[] stack) {
        for (StackTraceElement e : stack) {
            String cls = e.getClassName();
            for (String m : NOISE_MARKERS) {
                if (cls.contains(m)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Called from instrumented bytecode at method entry (1-arg form). */
    public static synchronized void record(String sink, Object a0) {
        record(sink, a0, null, null, null);
    }

    /**
     * Records {@code ProcessBuilder.start()} hits. The command list is read
     * here rather than in the instrumented bytecode: a self-referencing
     * INVOKEVIRTUAL inside a retransformed java.base class (JDK8) breaks
     * class definition with a circular NoClassDefFoundError.
     */
    public static synchronized void recordProcessStart(Object builder) {
        String command = String.valueOf(builder);
        try {
            command = String.valueOf(((ProcessBuilder) builder).command());
        } catch (Throwable ignored) {
            // keep the toString fallback
        }
        record("ProcessBuilder.start", command);
    }

    /** Called from instrumented bytecode at method entry. */
    public static synchronized void record(String sink, Object a0, Object a1, Object a2, Object a3) {
        try {
            if (!initDone) {
                init();
            }
            if (traceCount >= MAX_TRACES) {
                return;
            }
            StackTraceElement[] stack = Thread.currentThread().getStackTrace();
            if (isNoise(stack)) {
                return;
            }
            traceCount++;
            StringBuilder sb = new StringBuilder(512);
            sb.append("{\"ts_ms\":").append(System.currentTimeMillis());
            sb.append(",\"thread\":\"").append(jsonEscape(Thread.currentThread().getName())).append('"');
            sb.append(",\"sink\":\"").append(jsonEscape(sink)).append('"');
            sb.append(",\"language\":\"java\"");
            sb.append(",\"params\":[");
            Object[] args = {a0, a1, a2, a3};
            boolean first = true;
            for (Object a : args) {
                if (a == null) {
                    continue;
                }
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append('"').append(jsonEscape(stringify(a))).append('"');
            }
            sb.append("],\"stack\":[");
            appendStack(sb, stack);
            sb.append("]}\n");
            if (traceFile != null) {
                Files.write(traceFile, sb.toString().getBytes(StandardCharsets.UTF_8),
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            }
        } catch (Throwable ignored) {
            // instrumentation must never break the application
        }
    }

    private static void init() {
        initDone = true;
        String path = System.getenv("VERIFIER_TRACE_FILE");
        if (path == null || path.isEmpty()) {
            return;
        }
        traceFile = Paths.get(path);
        try {
            if (traceFile.getParent() != null) {
                Files.createDirectories(traceFile.getParent());
            }
        } catch (IOException ignored) {
        }
    }

    private static void appendStack(StringBuilder sb, StackTraceElement[] stack) {
        int n = 0;
        for (StackTraceElement e : stack) {
            String cls = e.getClassName();
            if (cls.startsWith("java.lang.Thread")
                    || cls.startsWith("java.lang.StackTraceElement")
                    || cls.startsWith("com.artex.verifier.agent.")) {
                continue;
            }
            if (n > 0) {
                sb.append(',');
            }
            sb.append('"').append(jsonEscape(e.getClassName() + "." + e.getMethodName()
                    + "(" + e.getFileName() + ":" + e.getLineNumber() + ")")).append('"');
            if (++n >= 10) {
                break;
            }
        }
    }

    private static String stringify(Object a) {
        String s;
        if (a instanceof byte[]) {
            byte[] b = (byte[]) a;
            s = new String(b, StandardCharsets.UTF_8).replace('\0', ' ');
        } else if (a instanceof char[]) {
            // M8-2: response-writer sinks pass char[] (PrintWriter.print/println(char[])).
            s = new String((char[]) a);
        } else if (a instanceof String[]) {
            StringBuilder sb = new StringBuilder();
            for (String x : (String[]) a) {
                if (sb.length() > 0) {
                    sb.append(' ');
                }
                sb.append(x == null ? "" : x);
            }
            s = sb.toString();
        } else if (a instanceof Object[]) {
            StringBuilder sb = new StringBuilder();
            for (Object x : (Object[]) a) {
                if (sb.length() > 0) {
                    sb.append(' ');
                }
                sb.append(String.valueOf(x));
            }
            s = sb.toString();
        } else if (a instanceof File) {
            s = ((File) a).getPath();
        } else {
            s = String.valueOf(a);
        }
        if (s.length() > MAX_PARAM_LEN) {
            s = s.substring(0, MAX_PARAM_LEN);
        }
        return s;
    }

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    /** Number of traces recorded so far (diagnostics only). */
    public static synchronized int count() {
        return traceCount;
    }
}
