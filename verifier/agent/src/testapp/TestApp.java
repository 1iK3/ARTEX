import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/**
 * Minimal vulnerable HTTP app used to smoke-test the ARTEX IAST agent.
 * Endpoints:
 *   GET /exec?cmd=<shell command>   CWE-78
 *   GET /read?file=<path>           CWE-22
 *   GET /fetch?url=<http url>       CWE-918
 *   GET /health
 */
public class TestApp {

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/exec", TestApp::handleExec);
        server.createContext("/read", TestApp::handleRead);
        server.createContext("/fetch", TestApp::handleFetch);
        server.createContext("/health", TestApp::handleHealth);
        server.start();
        System.out.println("TestApp listening on " + port);
    }

    static void handleExec(HttpExchange ex) throws IOException {
        String cmd = query(ex, "cmd");
        String[] argv;
        if (System.getProperty("os.name").toLowerCase().contains("windows")) {
            argv = new String[]{"cmd", "/c", cmd};
        } else {
            argv = new String[]{"/bin/sh", "-c", cmd};
        }
        Process p = Runtime.getRuntime().exec(argv);
        byte[] out = readAll(p.getInputStream());
        respond(ex, 200, new String(out, StandardCharsets.UTF_8));
    }

    static void handleRead(HttpExchange ex) throws IOException {
        String file = query(ex, "file");
        byte[] data;
        try (FileInputStream in = new FileInputStream(file)) {
            data = readAll(in);
        }
        respond(ex, 200, new String(data, StandardCharsets.UTF_8));
    }

    static void handleFetch(HttpExchange ex) throws IOException {
        String url = query(ex, "url");
        byte[] data;
        try (InputStream in = new URL(url).openStream()) {
            data = readAll(in);
        }
        respond(ex, 200, new String(data, StandardCharsets.UTF_8));
    }

    static void handleHealth(HttpExchange ex) throws IOException {
        respond(ex, 200, "ok");
    }

    static String query(HttpExchange ex, String key) throws IOException {
        String raw = ex.getRequestURI().getRawQuery();
        if (raw == null) {
            return "";
        }
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(key)) {
                return URLDecoder.decode(pair.substring(eq + 1), "UTF-8");
            }
        }
        return "";
    }

    static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        byte[] tmp = new byte[4096];
        int n;
        while ((n = in.read(tmp)) > 0) {
            buf.write(tmp, 0, n);
        }
        return buf.toByteArray();
    }

    static void respond(HttpExchange ex, int code, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }
}
