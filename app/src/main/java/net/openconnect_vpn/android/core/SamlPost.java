package net.openconnect_vpn.android.core;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/** Browsers reject data: intents. Serve the portal's auto-submit page once on loopback. */
final class SamlPost implements Closeable {
    private final ServerSocket listener;
    private final String path = "/" + UUID.randomUUID();

    SamlPost(byte[] page) throws IOException {
        listener = new ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"));
        new Thread(() -> serve(page), "GP SAML form").start();
    }

    String url() {
        return "http://127.0.0.1:" + listener.getLocalPort() + path;
    }

    private void serve(byte[] page) {
        try {
            while (!listener.isClosed()) {
                try (Socket client = listener.accept()) {
                    client.setSoTimeout(2000);
                    InputStream in = client.getInputStream();
                    StringBuilder request = new StringBuilder();
                    while (request.length() < 16384) {
                        int c = in.read();
                        if (c < 0) break;
                        request.append((char)c);
                        int n = request.length();
                        if (c == 10 && n >= 4 && request.substring(n - 4).equals("\r\n\r\n")) break;
                    }
                    if (!request.toString().startsWith("GET " + path + " HTTP/1.")) continue;
                    OutputStream out = client.getOutputStream();
                    String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                            + "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"
                            + "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; "
                            + "form-action https:; frame-ancestors 'none'; base-uri 'none'\r\n"
                            + "Connection: close\r\nContent-Length: " + page.length + "\r\n\r\n";
                    out.write(headers.getBytes(StandardCharsets.US_ASCII));
                    out.write(page);
                    out.flush();
                    return;
                } catch (IOException ignored) {
                    // A browser may open a speculative connection and close it.
                }
            }
        } finally {
            close();
        }
    }

    @Override public void close() {
        try { listener.close(); } catch (IOException ignored) {}
    }
}
