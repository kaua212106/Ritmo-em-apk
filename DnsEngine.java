package com.kaua.ritmo;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.HttpsURLConnection;

/** Decide o que fazer com cada consulta DNS e encaminha com alternativas. Java puro. */
public final class DnsEngine {
    public interface Rules {
        /** Entrada da lista que cobre o domínio, ou null. */
        String match(String domain);
        boolean detectorEnabled();
        boolean blockerEnabled();
        void onDetected(String entry, String domain);
        void onBlocked(String entry, String domain);
    }

    public interface Upstream {
        byte[] ask(byte[] query) throws Exception;
    }

    public interface Stages {
        /** Etapas em ordem; os servidores de uma mesma etapa são consultados em paralelo. */
        List<List<Upstream>> get();
    }

    private static final int MAX_TTL_MONITORED = 30;
    private static final int MAX_DNS_BYTES = 4000;

    private final Rules rules;
    private final Stages stages;
    private final ExecutorService pool = Executors.newCachedThreadPool();

    public DnsEngine(Rules rules, Stages stages) {
        this.rules = rules;
        this.stages = stages;
    }

    public void close() { pool.shutdownNow(); }

    public byte[] handle(byte[] query) {
        String domain = questionName(query);
        if (domain == null) return reply(query, 2);
        // Faz o Firefox não trocar o DNS do sistema por DoH automaticamente.
        if (domain.equals("use-application-dns.net") && rules.blockerEnabled()) return reply(query, 3);

        String entry = null;
        try {
            entry = rules.match(domain);
            if (entry != null) {
                boolean block = rules.blockerEnabled();
                if (rules.detectorEnabled()) rules.onDetected(entry, domain);
                if (block) {
                    rules.onBlocked(entry, domain);
                    return reply(query, 3);
                }
            }
        } catch (RuntimeException ignored) {
            // Falha ao registrar/avisar nunca pode derrubar a resolução.
            if (entry != null && rules.blockerEnabled()) return reply(query, 3);
        }

        byte[] answer = forward(query);
        if (answer == null) return reply(query, 2);
        // TTL curto para domínios monitorados: novas visitas voltam a consultar o DNS.
        if (entry != null) capTtl(answer, MAX_TTL_MONITORED);
        return answer.length > MAX_DNS_BYTES ? truncated(query) : answer;
    }

    byte[] forward(byte[] query) {
        byte[] softFailure = null;
        for (List<Upstream> stage : stages.get()) {
            if (stage.isEmpty()) continue;
            List<Callable<byte[]>> tasks = new ArrayList<>();
            for (Upstream u : stage) {
                tasks.add(() -> {
                    byte[] r = u.ask(query);
                    if (!isAnswerFor(query, r)) throw new IllegalStateException("resposta inválida");
                    int rcode = r[3] & 0x0F;
                    if (rcode == 2 || rcode == 5) throw new SoftFailure(r);
                    return r;
                });
            }
            try {
                return pool.invokeAny(tasks, 2500, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            } catch (java.util.concurrent.ExecutionException e) {
                if (e.getCause() instanceof SoftFailure) softFailure = ((SoftFailure) e.getCause()).answer;
            } catch (Exception timeout) {
                // Passa para a próxima etapa.
            }
        }
        return softFailure;
    }

    private static final class SoftFailure extends Exception {
        final byte[] answer;
        SoftFailure(byte[] answer) { this.answer = answer; }
    }

    private static boolean isAnswerFor(byte[] q, byte[] r) {
        return r != null && r.length >= 12 && r[0] == q[0] && r[1] == q[1] && (r[2] & 0x80) != 0;
    }

    /** UDP; se a resposta vier truncada, repete por TCP no mesmo servidor. */
    public static Upstream udp(InetSocketAddress server, int timeoutMs) {
        return query -> {
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.setSoTimeout(timeoutMs);
                socket.connect(server);
                socket.send(new DatagramPacket(query, query.length));
                byte[] buf = new byte[8192];
                DatagramPacket resp = new DatagramPacket(buf, buf.length);
                socket.receive(resp);
                byte[] out = java.util.Arrays.copyOf(buf, resp.getLength());
                if (out.length >= 12 && (out[2] & 0x02) != 0) return tcp(server, timeoutMs).ask(query);
                return out;
            }
        };
    }

    public static Upstream tcp(InetSocketAddress server, int timeoutMs) {
        return query -> {
            try (Socket socket = new Socket()) {
                socket.connect(server, timeoutMs);
                socket.setSoTimeout(timeoutMs);
                DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                out.writeShort(query.length);
                out.write(query);
                out.flush();
                DataInputStream in = new DataInputStream(socket.getInputStream());
                byte[] response = new byte[in.readUnsignedShort()];
                in.readFully(response);
                return response;
            }
        };
    }

    /** DNS sobre HTTPS por IP, para redes que bloqueiam a porta 53. */
    public static Upstream doh(String url, int timeoutMs) {
        return query -> {
            HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
            try {
                c.setConnectTimeout(timeoutMs);
                c.setReadTimeout(timeoutMs);
                c.setRequestMethod("POST");
                c.setRequestProperty("Content-Type", "application/dns-message");
                c.setRequestProperty("Accept", "application/dns-message");
                c.setDoOutput(true);
                try (OutputStream out = c.getOutputStream()) { out.write(query); }
                try (InputStream in = c.getInputStream()) {
                    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                    byte[] buf = new byte[2048];
                    int n;
                    while ((n = in.read(buf)) > 0 && bytes.size() < 65535) bytes.write(buf, 0, n);
                    return bytes.toByteArray();
                }
            } finally {
                c.disconnect();
            }
        };
    }

    public static String questionName(byte[] dns) {
        if (dns == null || dns.length < 13 || (dns[4] == 0 && dns[5] == 0)) return null;
        int pos = 12;
        StringBuilder host = new StringBuilder();
        while (pos < dns.length) {
            int len = dns[pos++] & 0xFF;
            if (len == 0) break;
            if (len > 63 || pos + len > dns.length) return null;
            if (host.length() > 0) host.append('.');
            host.append(new String(dns, pos, len, StandardCharsets.US_ASCII));
            pos += len;
        }
        return host.length() == 0 ? null : host.toString().toLowerCase(Locale.ROOT);
    }

    private static byte[] reply(byte[] query, int rcode) {
        if (query.length < 12) return null;
        // Mantém só o cabeçalho e a pergunta, sem registros adicionais (EDNS).
        int end = 12;
        while (end < query.length && query[end] != 0) end += (query[end] & 0xFF) + 1;
        end = Math.min(query.length, end + 5);
        byte[] out = java.util.Arrays.copyOf(query, end);
        out[2] = (byte) (0x80 | (query[2] & 0x01));
        out[3] = (byte) (0x80 | rcode);
        for (int i = 6; i < 12; i++) out[i] = 0;
        return out;
    }

    private static byte[] truncated(byte[] query) {
        byte[] out = reply(query, 0);
        out[2] |= 0x02;
        return out;
    }

    static void capTtl(byte[] r, int max) {
        try {
            int questions = u16(r, 4);
            int records = u16(r, 6) + u16(r, 8);
            int pos = 12;
            for (int i = 0; i < questions; i++) pos = skipName(r, pos) + 4;
            for (int i = 0; i < records; i++) {
                pos = skipName(r, pos);
                long ttl = ((long) u16(r, pos + 4) << 16) | u16(r, pos + 6);
                if (ttl > max) {
                    r[pos + 4] = r[pos + 5] = r[pos + 6] = 0;
                    r[pos + 7] = (byte) max;
                }
                pos += 10 + u16(r, pos + 8);
            }
        } catch (ArrayIndexOutOfBoundsException malformed) {
            // Resposta incomum: entrega como veio.
        }
    }

    private static int skipName(byte[] r, int pos) {
        while (true) {
            int len = r[pos] & 0xFF;
            if (len == 0) return pos + 1;
            if ((len & 0xC0) == 0xC0) return pos + 2;
            pos += len + 1;
        }
    }

    private static int u16(byte[] d, int off) {
        return ((d[off] & 0xFF) << 8) | (d[off + 1] & 0xFF);
    }
}
