package com.artex.verifier.agent;

import java.io.File;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.util.HashMap;
import java.util.Map;
import java.util.jar.JarFile;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * ARTEX IAST dynamic probe (M0).
 *
 * <p>A {@code -javaagent} that instruments JDK sink classes so that every
 * reach of a dangerous operation (process spawn, file open, URL fetch,
 * JNDI lookup, XML decode) is recorded to the file named by the
 * {@code VERIFIER_TRACE_FILE} environment variable.
 *
 * <p>Instrumented sinks (Java-visible entry points):
 * <ul>
 *   <li>java.lang.Runtime.exec* — command execution (CWE-78)</li>
 *   <li>java.lang.ProcessBuilder.start — command execution (CWE-78)</li>
 *   <li>java.io.FileInputStream / FileOutputStream / FileReader / FileWriter ctors — file access (CWE-22)</li>
 *   <li>java.nio.file.Files.readAllBytes / newInputStream / newByteChannel — file access (CWE-22)</li>
 *   <li>java.nio.file.Paths.get — path construction (CWE-22)</li>
 *   <li>java.net.URL.openConnection — SSRF (CWE-918)</li>
 *   <li>javax.naming.InitialContext.lookup — JNDI (CWE-502)</li>
 *   <li>java.beans.XMLDecoder ctor — unsafe deserialization (CWE-502)</li>
 *   <li>Connector/J 8.0.x / 5.1.x Statement/PreparedStatement.execute* and setXxx,
 *       Connection.prepareStatement — SQL injection (CWE-89); the JDBC
 *       interfaces cannot be instrumented, only their driver implementations</li>
 * </ul>
 *
 * <p>Native sinks (e.g. {@code UNIXProcess.forkAndExec}) cannot be instrumented
 * at bytecode level; the Java-visible callers above are the recorded evidence.
 */
public final class Agent implements ClassFileTransformer {

    private static final String RECORD_OWNER = "com/artex/verifier/agent/VerifierProbe";
    private static final String RECORD_DESC =
            "(Ljava/lang/String;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)V";

    /**
     * Sink table: class(/) -> (methodName -> sink label).
     * M0: OS command / file / URL / JNDI / XML decode; M1: mysql 8.x + 5.1
     * JDBC statement families; M2: cookie init (stored XSS), fastjson +
     * ObjectInputStream deserialization, DriverManager + postgres + mariadb
     * JDBC families. The premain retransform pass covers classes already
     * loaded before the agent (java.base / java.sql).
     */
    private static final Map<String, Map<String, String>> SINKS = new HashMap<String, Map<String, String>>();

    static {
        addSink("java/lang/Runtime", "exec", "Runtime.exec");
        addSink("java/lang/ProcessBuilder", "start", "ProcessBuilder.start");
        addSink("java/io/FileInputStream", "<init>", "FileInputStream.open");
        addSink("java/io/FileOutputStream", "<init>", "FileOutputStream.open");
        addSink("java/io/FileReader", "<init>", "FileReader.open");
        addSink("java/io/FileWriter", "<init>", "FileWriter.open");
        // NIO file APIs: Files.readAllBytes etc. open the file through
        // FileChannelImpl, NOT FileInputStream — without these sinks a
        // Files-based path traversal (e.g. java-sec-code PathTraversal) is
        // invisible to the probe.
        addSink("java/nio/file/Files", "readAllBytes", "Files.readAllBytes");
        addSink("java/nio/file/Files", "newInputStream", "Files.newInputStream");
        addSink("java/nio/file/Files", "newByteChannel", "Files.newByteChannel");
        addSink("java/nio/file/Paths", "get", "Paths.get");
        addSink("java/net/URL", "openConnection", "URL.openConnection");
        addSink("javax/naming/InitialContext", "lookup", "InitialContext.lookup");
        addSink("java/beans/XMLDecoder", "<init>", "XMLDecoder.open");
        // JDBC (CWE-89): the driver implementation classes load lazily on the
        // first query, so the transformer (canRetransform=true) instruments
        // them on load. Only implementation classes are transformable —
        // java.sql.Statement/PreparedStatement are interfaces. Both the
        // Connector/J 8.x (com.mysql.cj.jdbc) and 5.1.x (com.mysql.jdbc)
        // families are registered; unknown classes simply match nothing.
        // prepareStatement(String) carries the SQL text for dynamic SQL;
        // setXxx(int, String) carries the bound value for parameterised
        // statements (token hit on either is evidence).
        addSink("com/mysql/cj/jdbc/ConnectionImpl", "prepareStatement", "Connection.prepareStatement");
        addSink("com/mysql/cj/jdbc/StatementImpl", "executeQuery", "Statement.executeQuery");
        addSink("com/mysql/cj/jdbc/StatementImpl", "execute", "Statement.execute");
        addSink("com/mysql/cj/jdbc/StatementImpl", "executeUpdate", "Statement.executeUpdate");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "executeQuery", "PreparedStatement.executeQuery");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "execute", "PreparedStatement.execute");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "executeUpdate", "PreparedStatement.executeUpdate");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "executeQuery", "PreparedStatement.executeQuery");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "execute", "PreparedStatement.execute");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "executeUpdate", "PreparedStatement.executeUpdate");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "setString", "PreparedStatement.setString");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "setObject", "PreparedStatement.setObject");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "setInt", "PreparedStatement.setInt");
        addSink("com/mysql/cj/jdbc/ClientPreparedStatement", "setBytes", "PreparedStatement.setBytes");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "setString", "PreparedStatement.setString");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "setObject", "PreparedStatement.setObject");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "setInt", "PreparedStatement.setInt");
        addSink("com/mysql/cj/jdbc/ServerPreparedStatement", "setBytes", "PreparedStatement.setBytes");
        addSink("com/mysql/jdbc/ConnectionImpl", "prepareStatement", "Connection.prepareStatement");
        addSink("com/mysql/jdbc/StatementImpl", "executeQuery", "Statement.executeQuery");
        addSink("com/mysql/jdbc/StatementImpl", "execute", "Statement.execute");
        addSink("com/mysql/jdbc/StatementImpl", "executeUpdate", "Statement.executeUpdate");
        addSink("com/mysql/jdbc/PreparedStatement", "executeQuery", "PreparedStatement.executeQuery");
        addSink("com/mysql/jdbc/PreparedStatement", "execute", "PreparedStatement.execute");
        addSink("com/mysql/jdbc/PreparedStatement", "executeUpdate", "PreparedStatement.executeUpdate");
        addSink("com/mysql/jdbc/PreparedStatement", "setString", "PreparedStatement.setString");
        addSink("com/mysql/jdbc/PreparedStatement", "setObject", "PreparedStatement.setObject");
        addSink("com/mysql/jdbc/PreparedStatement", "setInt", "PreparedStatement.setInt");
        addSink("com/mysql/jdbc/PreparedStatement", "setBytes", "PreparedStatement.setBytes");
        // M2-2: stored-XSS (cookie write) and deserialization sinks. Cookie
        // <init> records the name+value args (the value carries the taint);
        // fastjson parse* covers JSON deserialization; ObjectInputStream
        // readObject/readUnshared covers native Java deserialization.
        addSink("javax/servlet/http/Cookie", "<init>", "Cookie.init");
        addSink("java/io/ObjectInputStream", "readObject", "ObjectInputStream.readObject");
        addSink("java/io/ObjectInputStream", "readUnshared", "ObjectInputStream.readUnshared");
        addSink("com/alibaba/fastjson/JSON", "parseObject", "JSON.parseObject");
        addSink("com/alibaba/fastjson/JSON", "parse", "JSON.parse");
        addSink("com/alibaba/fastjson/JSON", "parseArray", "JSON.parseArray");
        // M2-3: JDBC driver-manager entry point plus the postgres and mariadb
        // driver families (mirrors the mysql 8.x/5.1 sets above).
        addSink("java/sql/DriverManager", "getConnection", "DriverManager.getConnection");
        addSink("org/postgresql/jdbc/PgConnection", "prepareStatement", "Connection.prepareStatement");
        addSink("org/postgresql/jdbc/PgStatement", "executeQuery", "Statement.executeQuery");
        addSink("org/postgresql/jdbc/PgStatement", "execute", "Statement.execute");
        addSink("org/postgresql/jdbc/PgStatement", "executeUpdate", "Statement.executeUpdate");
        addSink("org/postgresql/jdbc/PgPreparedStatement", "setString", "PreparedStatement.setString");
        addSink("org/postgresql/jdbc/PgPreparedStatement", "setObject", "PreparedStatement.setObject");
        addSink("org/postgresql/jdbc/PgPreparedStatement", "setInt", "PreparedStatement.setInt");
        addSink("org/postgresql/jdbc/PgPreparedStatement", "setBytes", "PreparedStatement.setBytes");
        addSink("org/mariadb/jdbc/MariaDbConnection", "prepareStatement", "Connection.prepareStatement");
        addSink("org/mariadb/jdbc/MariaDbStatement", "executeQuery", "Statement.executeQuery");
        addSink("org/mariadb/jdbc/MariaDbStatement", "execute", "Statement.execute");
        addSink("org/mariadb/jdbc/MariaDbStatement", "executeUpdate", "Statement.executeUpdate");
        addSink("org/mariadb/jdbc/MariaDbPreparedStatement", "setString", "PreparedStatement.setString");
        addSink("org/mariadb/jdbc/MariaDbPreparedStatement", "setObject", "PreparedStatement.setObject");
        addSink("org/mariadb/jdbc/MariaDbPreparedStatement", "setInt", "PreparedStatement.setInt");
        addSink("org/mariadb/jdbc/MariaDbPreparedStatement", "setBytes", "PreparedStatement.setBytes");
        addSink("org/mariadb/jdbc/MariaDbServerPreparedStatement", "executeQuery", "PreparedStatement.executeQuery");
        addSink("org/mariadb/jdbc/MariaDbServerPreparedStatement", "execute", "PreparedStatement.execute");
        addSink("org/mariadb/jdbc/MariaDbServerPreparedStatement", "executeUpdate", "PreparedStatement.executeUpdate");
        // M8-2 response-writer sinks: tainted content written into the HTTP
        // response (XSS echo, path echo, ...). PrintWriter is concrete and
        // bootstrap-loaded, BUT containers wrap it: Jetty 9.4 getWriter()
        // returns org/eclipse/jetty/server/ResponseWriter (extends
        // PrintWriter, overrides print/println/write/append), so the servlet's
        // calls dispatch to the OVERRIDE and never reach the instrumented
        // base. transform() therefore walks the superclass/interfaces chain
        // (sinkMethodsFor) and instruments overriding methods with the
        // ancestor's label. NOTE: byte responses via ServletOutputStream.write
        // are NOT covered — the abstract javax/servlet/ServletOutputStream is
        // never loaded as itself and concrete subtypes differ per container.
        addSink("java/io/PrintWriter", "print", "PrintWriter.print");
        addSink("java/io/PrintWriter", "println", "PrintWriter.println");
        addSink("java/io/PrintWriter", "write", "PrintWriter.write");
        addSink("java/io/PrintWriter", "append", "PrintWriter.append");
    }

    private static void addSink(String cls, String method, String label) {
        Map<String, String> m = SINKS.get(cls);
        if (m == null) {
            m = new HashMap<String, String>();
            SINKS.put(cls, m);
        }
        m.put(method, label);
    }

    /** className -> direct superclass internal name, recorded at transform time. */
    private static final java.util.concurrent.ConcurrentHashMap<String, String> superNames =
            new java.util.concurrent.ConcurrentHashMap<String, String>();

    /** className -> implemented interface internal names, recorded at transform time. */
    private static final java.util.concurrent.ConcurrentHashMap<String, String[]> ifaceNames =
            new java.util.concurrent.ConcurrentHashMap<String, String[]>();

    /**
     * Returns the sink method table that applies to {@code className}: the
     * class's own table if present, otherwise the first table found walking
     * the recorded superclass/interface chain. Containers override sink
     * methods in subclasses (Jetty {@code ResponseWriter.println} overrides
     * {@code java.io.PrintWriter.println}); the overriding method is the real
     * call target and must be instrumented with the ancestor's label.
     */
    private static Map<String, String> sinkMethodsFor(String className) {
        Map<String, String> direct = SINKS.get(className);
        if (direct != null) {
            return direct;
        }
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<String>();
        java.util.HashSet<String> seen = new java.util.HashSet<String>();
        queue.add(className);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            if (!seen.add(cur)) {
                continue;
            }
            direct = SINKS.get(cur);
            if (direct != null) {
                return direct;
            }
            String sup = superNames.get(cur);
            if (sup != null) {
                queue.add(sup);
            }
            String[] ifs = ifaceNames.get(cur);
            if (ifs != null) {
                for (String in : ifs) {
                    queue.add(in);
                }
            }
        }
        return null;
    }

    /**
     * Loads the rule-derived sink manifest (TSV, generated by
     * {@code scripts/gen-verifier-sink-manifest.py} from
     * {@code audit/data/audit-registry.json}). The hand-written table above is the
     * minimal bootstrap; the manifest adds every registry sink whose class is
     * concrete-instrumentable, so new target projects are covered without code
     * changes. Lines are {@code internalClass<TAB>method<TAB>label}; '#' comments
     * are skipped.
     *
     * <p>The manifest is NOT embedded in the agent jar: JDK8 launchers (Temurin
     * 8u504 observed) abort {@code -javaagent} with
     * "FATAL ERROR in native method: processing of -javaagent failed" when the
     * jar carries a large extra data entry at all. Instead the daemon mounts the
     * TSV into the container and points the agent at the host path via
     * {@code -Dartex.sinks.tsv} / {@code ARTEX_SINKS_TSV}.
     */
    private static int loadSinkManifest() {
        String path = System.getProperty("artex.sinks.tsv");
        if (path == null || path.isEmpty()) {
            path = System.getenv("ARTEX_SINKS_TSV");
        }
        if (path != null && !path.isEmpty()) {
            try (java.io.InputStream in = new java.io.FileInputStream(path)) {
                return readSinkManifest(in);
            } catch (Throwable ignored) {
                // fall through to the embedded fallback (if any)
            }
        }
        try (java.io.InputStream in = Agent.class.getResourceAsStream(
                "/com/artex/verifier/agent/verifier-sinks.tsv")) {
            if (in == null) {
                return 0;
            }
            return readSinkManifest(in);
        } catch (Throwable ignored) {
            // manifest is an enhancement; the bootstrap table still works
        }
        return 0;
    }

    private static int readSinkManifest(java.io.InputStream in) throws java.io.IOException {
        int n = 0;
        java.io.BufferedReader r = new java.io.BufferedReader(
                new java.io.InputStreamReader(in, java.nio.charset.StandardCharsets.UTF_8));
        String line;
        while ((line = r.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty() || line.charAt(0) == '#') {
                continue;
            }
            String[] p = line.split("\t", -1);
            if (p.length != 3 || p[0].isEmpty() || p[1].isEmpty() || p[2].isEmpty()) {
                continue;
            }
            addSink(p[0], p[1], p[2]);
            n++;
        }
        return n;
    }

    public static void premain(String agentArgs, Instrumentation inst) {
        StringBuilder dbg = new StringBuilder();
        dbg.append("premain agentArgs=").append(agentArgs).append('\n');
        dbg.append("traceFile env=").append(System.getenv("VERIFIER_TRACE_FILE")).append('\n');
        try {
            java.net.URL jar = Agent.class.getProtectionDomain().getCodeSource().getLocation();
            dbg.append("codeSource=").append(jar).append('\n');
            if (jar != null && "file".equals(jar.getProtocol())) {
                // Append a MINIMAL jar containing only VerifierProbe to the
                // bootstrap search path: instrumented java.base classes must
                // resolve VerifierProbe via the bootstrap loader. ASM must NOT
                // be visible to the bootstrap loader (dual-loading breaks it).
                File agentJar = new File(jar.toURI());
                File bootJar = new File(agentJar.getParentFile(), "verifier-boot.jar");
                if (bootJar.isFile()) {
                    inst.appendToBootstrapClassLoaderSearch(new JarFile(bootJar));
                    dbg.append("bootstrap append OK ").append(bootJar).append('\n');
                } else {
                    dbg.append("bootstrap jar MISSING: ").append(bootJar).append('\n');
                }
            }
        } catch (Throwable tBoot) {
            dbg.append("bootstrap append FAIL: ").append(tBoot).append('\n');
            // instrumented java.base classes resolve VerifierProbe via the
            // system loader in that case; retransform below may still work.
        }
        Agent t = new Agent();
        inst.addTransformer(t, true);
        int manifestSinks = loadSinkManifest();
        dbg.append("manifest sinks=").append(manifestSinks).append('\n');
        // java.lang.Runtime may already be loaded before premain: retransform it.
        try {
            int n = 0;
            for (Class<?> c : inst.getAllLoadedClasses()) {
                if (c.getName() == null) {
                    continue;
                }
                String n0 = c.getName().replace('.', '/');
                if (sinkMethodsFor(n0) != null) {
                    dbg.append("loaded sink class: ").append(n0)
                            .append(" modifiable=").append(inst.isModifiableClass(c)).append('\n');
                    if (inst.isModifiableClass(c)) {
                        inst.retransformClasses(c);
                        n++;
                    }
                }
            }
            dbg.append("retransformed=").append(n).append('\n');
        } catch (Throwable tRet) {
            dbg.append("retransform FAIL: ").append(tRet).append('\n');
        }
        if ("1".equals(System.getenv("VERIFIER_DEBUG"))) {
            try {
                java.nio.file.Files.write(java.nio.file.Paths.get("agent-debug.txt"),
                        dbg.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            } catch (Throwable ignored) {
            }
        }
    }

    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        if (className == null) {
            return null;
        }
        try {
            ClassReader reader = new ClassReader(classfileBuffer);
            // Seed the hierarchy from THIS classfile BEFORE the walk: a sink
            // subclass is typically loaded lazily (Jetty ResponseWriter loads
            // on the first request), so its first transform is the only chance
            // to discover its ancestors. Recording after the walk (as before)
            // returned null for first loads and the override was never
            // instrumented.
            if (SINKS.get(className) == null) {
                String sup = reader.getSuperName();
                if (sup != null) {
                    superNames.putIfAbsent(className, sup);
                }
                String[] ifs = reader.getInterfaces();
                if (ifs != null && ifs.length > 0) {
                    ifaceNames.putIfAbsent(className, ifs);
                }
            }
            Map<String, String> methodSinks = sinkMethodsFor(className);
            if (methodSinks == null) {
                return null;
            }
            // COMPUTE_MAXS only: frames are preserved verbatim (the entry
            // instrumentation has net-zero stack effect, so original frames
            // stay valid), and COMPUTE_FRAMES is avoided — it resolves frame
            // types via getCommonSuperClass/Class.forName, which fails for
            // app-loader classes (e.g. com.mysql.cj.jdbc.* inside a Spring
            // Boot fat jar) invisible to the agent classloader, silently
            // dropping the whole transformation.
            ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
            reader.accept(new SinkClassVisitor(writer, methodSinks), 0);
            byte[] bytes = writer.toByteArray();
            dbg("transform ok " + className + " bytes=" + bytes.length);
            return bytes;
        } catch (Throwable t) {
            dbg("transform FAIL " + className + " : " + t);
            return null; // never break the JVM
        }
    }

    private static void dbg(String msg) {
        if (!"1".equals(System.getenv("VERIFIER_DEBUG"))) {
            return;
        }
        try {
            java.nio.file.Files.write(java.nio.file.Paths.get("agent-debug.txt"),
                    (msg + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (Throwable ignored) {
        }
    }

    private Agent() {
    }

    /** Rewrites the sink methods of one class. */
    private static final class SinkClassVisitor extends ClassVisitor {
        private final Map<String, String> methodSinks;

        SinkClassVisitor(ClassVisitor cv, Map<String, String> methodSinks) {
            super(Opcodes.ASM9, cv);
            this.methodSinks = methodSinks;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String desc,
                                         String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, desc, signature, exceptions);
            String label = methodSinks.get(name);
            if (label == null) {
                return mv;
            }
            return new SinkMethodVisitor(mv, access, name, desc, label);
        }
    }

    /** Emits {@code VerifierProbe.record(...)} at method entry. */
    private static final class SinkMethodVisitor extends MethodVisitor {
        private final int access;
        private final String name;
        private final Type[] argTypes;
        private final String label;

        SinkMethodVisitor(MethodVisitor mv, int access, String name, String desc, String label) {
            super(Opcodes.ASM9, mv);
            this.access = access;
            this.name = name;
            this.argTypes = Type.getArgumentTypes(desc);
            this.label = label;
        }

        @Override
        public void visitCode() {
            super.visitCode();
            mv.visitLdcInsn(label);
            if (label.endsWith("ProcessBuilder.start")) {
                // start() takes no args; record the command list instead of the
                // ProcessBuilder.toString() so the token payload stays visible.
                // Delegate through a static helper: a self-referencing
                // INVOKEVIRTUAL on a retransformed java.base class (JDK8)
                // triggers a circular NoClassDefFoundError.
                mv.visitVarInsn(Opcodes.ALOAD, 0);
                mv.visitMethodInsn(Opcodes.INVOKESTATIC, RECORD_OWNER, "recordProcessStart",
                        "(Ljava/lang/Object;)V", false);
                return;
            }
            boolean isStatic = (access & Opcodes.ACC_STATIC) != 0;
            // Constructors: `this` is uninitialized at visitCode entry and the
            // verifier forbids passing uninitializedThis to any method other
            // than the current class <init> (JVMS 4.10.1.9) — passing it to
            // VerifierProbe.record would fail the class with VerifyError.
            // Record the argument list only (the tainted value is an arg).
            boolean isCtor = "<init>".equals(name);
            // slots: instance methods start with `this` at slot 0
            int slot = isStatic ? 0 : 1;
            int argIdx = 0;
            if (!isStatic && !isCtor) {
                pushArg(Type.getObjectType("java/lang/Object"), 0, true);
                argIdx = 1;
            }
            for (int i = 0; i < argTypes.length && argIdx < 4; i++, argIdx++) {
                Type t = argTypes[i];
                pushArg(t, slot, false);
                slot += t.getSize();
            }
            for (; argIdx < 4; argIdx++) {
                mv.visitInsn(Opcodes.ACONST_NULL);
            }
            mv.visitMethodInsn(Opcodes.INVOKESTATIC, RECORD_OWNER, "record", RECORD_DESC, false);
        }

        /** Loads argument at slot and boxes it into an Object on the stack. */
        private void pushArg(Type t, int slot, boolean isThis) {
            switch (t.getSort()) {
                case Type.BOOLEAN:
                    mv.visitVarInsn(Opcodes.ILOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Boolean", "valueOf",
                            "(Z)Ljava/lang/Boolean;", false);
                    return;
                case Type.BYTE:
                    mv.visitVarInsn(Opcodes.ILOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Byte", "valueOf",
                            "(B)Ljava/lang/Byte;", false);
                    return;
                case Type.CHAR:
                    mv.visitVarInsn(Opcodes.ILOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Character", "valueOf",
                            "(C)Ljava/lang/Character;", false);
                    return;
                case Type.SHORT:
                    mv.visitVarInsn(Opcodes.ILOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Short", "valueOf",
                            "(S)Ljava/lang/Short;", false);
                    return;
                case Type.INT:
                    mv.visitVarInsn(Opcodes.ILOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                            "(I)Ljava/lang/Integer;", false);
                    return;
                case Type.LONG:
                    mv.visitVarInsn(Opcodes.LLOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf",
                            "(J)Ljava/lang/Long;", false);
                    return;
                case Type.FLOAT:
                    mv.visitVarInsn(Opcodes.FLOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf",
                            "(F)Ljava/lang/Float;", false);
                    return;
                case Type.DOUBLE:
                    mv.visitVarInsn(Opcodes.DLOAD, slot);
                    mv.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf",
                            "(D)Ljava/lang/Double;", false);
                    return;
                default:
                    mv.visitVarInsn(Opcodes.ALOAD, slot);
            }
        }

        @Override
        public void visitMaxs(int maxStack, int maxLocals) {
            super.visitMaxs(maxStack + 24, maxLocals);
        }
    }
}
