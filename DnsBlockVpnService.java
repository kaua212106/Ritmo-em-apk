package com.kaua.ritmo;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.Settings;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Ritmo VPN - modo preciso.
 *
 * Apenas o DNS interno do Ritmo entra no túnel. O tráfego normal dos apps não
 * passa pela VPN, portanto um IP compartilhado por vários sites nunca é
 * bloqueado por engano. Domínios cadastrados (e seus subdomínios) recebem
 * NXDOMAIN; todo o restante é resolvido normalmente.
 */
public class DnsBlockVpnService extends VpnService {
    public static final String ACTION_START = "com.kaua.ritmo.START_BLOCKER";
    public static final String ACTION_STOP = "com.kaua.ritmo.STOP_BLOCKER";
    public static final String ACTION_REBUILD = "com.kaua.ritmo.REBUILD_BLOCKER";

    private static final String VPN_IPV4 = "10.111.222.1";
    private static final String DNS_IPV4 = "10.111.222.2";
    private static final String VPN_IPV6 = "fd66:7269:746d:6f::1";
    private static final String DNS_IPV6 = "fd66:7269:746d:6f::2";

    private static final String CHANNEL_ID = "ritmo_blocker";
    private static final int NOTIFICATION_ID = 41;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final AtomicInteger generation = new AtomicInteger(0);

    private volatile boolean intentionalStop;
    private volatile boolean establishing;
    private volatile ParcelFileDescriptor tun;
    private volatile Thread worker;
    private volatile long lastOverlayAt;
    private volatile String lastOverlayDomain = "";

    @Override
    public void onCreate() {
        super.onCreate();
        BlocklistStore.setVpnActive(this, false);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();

        if (ACTION_STOP.equals(action)) {
            intentionalStop = true;
            BlocklistStore.setProtectionEnabled(this, false);
            stopVpnInternal();
            stopSelf();
            return START_NOT_STICKY;
        }

        if (intent == null && !BlocklistStore.isProtectionEnabled(this)) {
            stopSelf();
            return START_NOT_STICKY;
        }

        intentionalStop = false;
        BlocklistStore.setProtectionEnabled(this, true);
        startInForeground();

        // Alterar a lista não exige reconstruir a VPN. A lista é consultada em
        // tempo real e isso evita quedas rápidas da VPN sempre ativa.
        if (tun == null) establishVpnAsync();

        return START_STICKY;
    }

    private void startInForeground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "Bloqueio de sites",
                    NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription("Mantém a VPN local de bloqueio do Ritmo ativa.");
            nm.createNotificationChannel(channel);
        }

        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this,
                0,
                open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        Notification notification = builder
                .setContentTitle("Ritmo protegendo sua navegação")
                .setContentText("VPN local ativa • bloqueio preciso por domínio")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();

        startForeground(NOTIFICATION_ID, notification);
    }

    private synchronized void establishVpnAsync() {
        if (intentionalStop || establishing || tun != null) return;
        establishing = true;
        new Thread(() -> {
            try {
                establishVpn();
            } finally {
                establishing = false;
            }
        }, "RitmoVpnEstablish").start();
    }

    private void establishVpn() {
        ParcelFileDescriptor newTun = null;
        try {
            Builder builder = new Builder()
                    .setSession("Ritmo - Bloqueio de sites")
                    .setMtu(1500)
                    .addAddress(VPN_IPV4, 32)
                    .addDnsServer(DNS_IPV4)
                    .addRoute(DNS_IPV4, 32)
                    .setBlocking(true);

            try {
                builder.addAddress(VPN_IPV6, 128)
                        .addDnsServer(DNS_IPV6)
                        .addRoute(DNS_IPV6, 128);
            } catch (Exception ignored) {
                // Algumas ROMs não aceitam IPv6 no VpnService. IPv4 continua.
            }

            newTun = builder.establish();
            if (newTun == null) throw new IOException("VPN não pôde ser estabelecida");

            final ParcelFileDescriptor workerTun = newTun;
            int gen = generation.incrementAndGet();
            ParcelFileDescriptor oldTun = tun;
            tun = workerTun;
            BlocklistStore.setVpnActive(this, true);

            Thread newWorker = new Thread(
                    () -> runLoop(workerTun, gen),
                    "RitmoVpnDns-" + gen
            );
            worker = newWorker;
            newWorker.start();

            if (oldTun != null) {
                try { oldTun.close(); } catch (Exception ignored) {}
            }
        } catch (Exception e) {
            if (newTun != null) {
                try { newTun.close(); } catch (Exception ignored) {}
            }
            if (tun == null) {
                BlocklistStore.setVpnActive(this, false);
                scheduleRecovery();
            }
        }
    }

    private void runLoop(ParcelFileDescriptor localTun, int gen) {
        try (FileInputStream in = new FileInputStream(localTun.getFileDescriptor());
             FileOutputStream out = new FileOutputStream(localTun.getFileDescriptor())) {

            byte[] packet = new byte[32767];
            while (!intentionalStop && gen == generation.get()) {
                int len = in.read(packet);
                if (len <= 0) continue;
                byte[] copy = Arrays.copyOf(packet, len);
                byte[] response = processPacket(copy);
                if (response != null) {
                    out.write(response);
                    out.flush();
                }
            }
        } catch (IOException ignored) {
        } finally {
            if (gen == generation.get() && !intentionalStop) {
                tun = null;
                BlocklistStore.setVpnActive(this, false);
                if (BlocklistStore.isProtectionEnabled(this)) scheduleRecovery();
            }
        }
    }

    private byte[] processPacket(byte[] ipPacket) {
        try {
            if (ipPacket.length < 1) return null;
            int version = (ipPacket[0] >> 4) & 0x0F;
            if (version == 4) return processIpv4(ipPacket);
            if (version == 6) return processIpv6(ipPacket);
        } catch (Exception ignored) {}
        return null;
    }

    private byte[] processIpv4(byte[] packet) throws Exception {
        if (packet.length < 20) return null;
        int ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || packet.length < ihl) return null;

        String dst = InetAddress.getByAddress(Arrays.copyOfRange(packet, 16, 20)).getHostAddress();
        if (!DNS_IPV4.equals(dst)) return null;
        return processIpv4UdpDns(packet, ihl);
    }

    private byte[] processIpv6(byte[] packet) throws Exception {
        if (packet.length < 40) return null;
        String dst = InetAddress.getByAddress(Arrays.copyOfRange(packet, 24, 40)).getHostAddress();
        String normalizedDns = InetAddress.getByName(DNS_IPV6).getHostAddress();
        if (!normalizedDns.equals(dst)) return null;
        return processIpv6UdpDns(packet);
    }

    private byte[] processIpv4UdpDns(byte[] packet, int ihl) {
        if (packet.length < ihl + 8) return null;
        if ((packet[9] & 0xFF) != 17) return null;

        int srcPort = u16(packet, ihl);
        int dstPort = u16(packet, ihl + 2);
        if (dstPort != 53) return null;

        int udpLength = u16(packet, ihl + 4);
        int dnsOffset = ihl + 8;
        int dnsLength = Math.min(Math.max(0, udpLength - 8), packet.length - dnsOffset);
        if (dnsLength < 12) return null;

        byte[] dnsQuery = Arrays.copyOfRange(packet, dnsOffset, dnsOffset + dnsLength);
        byte[] dnsResponse = resolveDnsQuery(dnsQuery);
        return buildUdpIpv4Response(packet, srcPort, dnsResponse);
    }

    private byte[] processIpv6UdpDns(byte[] packet) {
        if (packet.length < 48) return null;
        int nextHeader = packet[6] & 0xFF;
        if (nextHeader != 17) return null;

        int udpOffset = 40;
        int srcPort = u16(packet, udpOffset);
        int dstPort = u16(packet, udpOffset + 2);
        if (dstPort != 53) return null;

        int udpLength = u16(packet, udpOffset + 4);
        int dnsOffset = udpOffset + 8;
        int dnsLength = Math.min(Math.max(0, udpLength - 8), packet.length - dnsOffset);
        if (dnsLength < 12) return null;

        byte[] dnsQuery = Arrays.copyOfRange(packet, dnsOffset, dnsOffset + dnsLength);
        byte[] dnsResponse = resolveDnsQuery(dnsQuery);
        return buildUdpIpv6Response(packet, srcPort, dnsResponse);
    }

    private byte[] resolveDnsQuery(byte[] query) {
        String domain = readQuestionName(query);
        if (domain == null) return buildServerFailure(query);

        if (BlocklistStore.isBlocked(this, domain)) {
            showBlockedOverlay(domain);
            return buildNxDomain(query);
        }

        byte[] forwarded = forwardDns(query);
        return forwarded == null ? buildServerFailure(query) : forwarded;
    }

    /**
     * Prefere os DNS da rede física atual e mantém resolvers públicos como
     * fallback. Nunca cria rotas para esses IPs, portanto DNS Seguro não quebra
     * a navegação inteira.
     */
    private List<String> getResolverCandidates() {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm != null) {
                for (Network network : cm.getAllNetworks()) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                    if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                    LinkProperties lp = cm.getLinkProperties(network);
                    if (lp == null) continue;
                    for (InetAddress dns : lp.getDnsServers()) {
                        if (dns != null) out.add(dns.getHostAddress());
                    }
                }
            }
        } catch (Exception ignored) {}

        out.add("1.1.1.1");
        out.add("8.8.8.8");
        out.add("9.9.9.9");
        return new ArrayList<>(out);
    }

    private byte[] sendDirectDns(byte[] query, String resolver) {
        try (DatagramSocket socket = new DatagramSocket()) {
            try { protect(socket); } catch (Exception ignored) {}
            socket.setSoTimeout(1600);
            DatagramPacket req = new DatagramPacket(
                    query,
                    query.length,
                    InetAddress.getByName(resolver),
                    53
            );
            socket.send(req);
            byte[] buf = new byte[8192];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            socket.receive(resp);
            return Arrays.copyOf(resp.getData(), resp.getLength());
        } catch (Exception e) {
            return null;
        }
    }

    private byte[] forwardDns(byte[] query) {
        for (String resolver : getResolverCandidates()) {
            byte[] response = sendDirectDns(query, resolver);
            if (response != null) return response;
        }
        return null;
    }

    private String readQuestionName(byte[] dns) {
        try {
            if (dns.length < 13 || u16(dns, 4) < 1) return null;
            int pos = 12;
            StringBuilder host = new StringBuilder();
            while (pos < dns.length) {
                int len = dns[pos++] & 0xFF;
                if (len == 0) break;
                if ((len & 0xC0) != 0 || len > 63 || pos + len > dns.length) return null;
                if (host.length() > 0) host.append('.');
                host.append(new String(dns, pos, len, StandardCharsets.US_ASCII));
                pos += len;
            }
            String value = host.toString().toLowerCase(Locale.ROOT);
            return value.isEmpty() ? null : value;
        } catch (Exception e) {
            return null;
        }
    }

    private void showBlockedOverlay(String domain) {
        if (!Settings.canDrawOverlays(this)) return;

        long now = System.currentTimeMillis();
        if (domain.equals(lastOverlayDomain) && now - lastOverlayAt < 8000) return;
        if (now - lastOverlayAt < 2000) return;

        lastOverlayAt = now;
        lastOverlayDomain = domain;

        try {
            Intent overlay = new Intent(this, BlockedOverlayService.class);
            overlay.putExtra(BlockedOverlayService.EXTRA_DOMAIN, domain);
            startService(overlay);
        } catch (Exception ignored) {}
    }

    private byte[] buildNxDomain(byte[] query) {
        byte[] out = Arrays.copyOf(query, query.length);
        int originalFlags = u16(query, 2);
        int flags = 0x8000 | (originalFlags & 0x0100) | 0x0080 | 0x0003;
        put16(out, 2, flags);
        put16(out, 6, 0);
        put16(out, 8, 0);
        put16(out, 10, 0);
        return out;
    }

    private byte[] buildServerFailure(byte[] query) {
        byte[] out = Arrays.copyOf(query, query.length);
        int originalFlags = u16(query, 2);
        int flags = 0x8000 | (originalFlags & 0x0100) | 0x0080 | 0x0002;
        put16(out, 2, flags);
        put16(out, 6, 0);
        put16(out, 8, 0);
        put16(out, 10, 0);
        return out;
    }

    private byte[] buildUdpIpv4Response(byte[] request, int clientPort, byte[] dnsPayload) {
        int ihl = 20;
        int totalLength = ihl + 8 + dnsPayload.length;
        byte[] out = new byte[totalLength];
        out[0] = 0x45;
        put16(out, 2, totalLength);
        put16(out, 6, 0x4000);
        out[8] = 64;
        out[9] = 17;
        System.arraycopy(request, 16, out, 12, 4);
        System.arraycopy(request, 12, out, 16, 4);
        put16(out, 10, 0);
        put16(out, 10, ipv4Checksum(out, 0, ihl));
        put16(out, ihl, 53);
        put16(out, ihl + 2, clientPort);
        put16(out, ihl + 4, 8 + dnsPayload.length);
        put16(out, ihl + 6, 0);
        System.arraycopy(dnsPayload, 0, out, ihl + 8, dnsPayload.length);
        return out;
    }

    private byte[] buildUdpIpv6Response(byte[] request, int clientPort, byte[] dnsPayload) {
        int udpLength = 8 + dnsPayload.length;
        byte[] out = new byte[40 + udpLength];
        out[0] = 0x60;
        put16(out, 4, udpLength);
        out[6] = 17;
        out[7] = 64;
        System.arraycopy(request, 24, out, 8, 16);
        System.arraycopy(request, 8, out, 24, 16);
        int udp = 40;
        put16(out, udp, 53);
        put16(out, udp + 2, clientPort);
        put16(out, udp + 4, udpLength);
        put16(out, udp + 6, 0);
        System.arraycopy(dnsPayload, 0, out, udp + 8, dnsPayload.length);
        int checksum = udpIpv6Checksum(out, udp, udpLength);
        if (checksum == 0) checksum = 0xFFFF;
        put16(out, udp + 6, checksum);
        return out;
    }

    private int udpIpv6Checksum(byte[] packet, int udpOffset, int udpLength) {
        long sum = 0;
        sum = checksumWords(packet, 8, 16, sum);
        sum = checksumWords(packet, 24, 16, sum);
        sum += (udpLength >> 16) & 0xFFFF;
        sum += udpLength & 0xFFFF;
        sum += 17;
        sum = checksumWords(packet, udpOffset, udpLength, sum);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum) & 0xFFFF;
    }

    private long checksumWords(byte[] data, int offset, int length, long initial) {
        long sum = initial;
        int end = Math.min(data.length, offset + length);
        for (int i = offset; i < end; i += 2) {
            int hi = data[i] & 0xFF;
            int lo = (i + 1 < end) ? (data[i + 1] & 0xFF) : 0;
            sum += (hi << 8) | lo;
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return sum;
    }

    private int ipv4Checksum(byte[] data, int offset, int length) {
        long sum = checksumWords(data, offset, length, 0);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum) & 0xFFFF;
    }

    private int u16(byte[] data, int off) {
        if (off < 0 || off + 1 >= data.length) return 0;
        return ((data[off] & 0xFF) << 8) | (data[off + 1] & 0xFF);
    }

    private void put16(byte[] data, int off, int value) {
        data[off] = (byte) ((value >> 8) & 0xFF);
        data[off + 1] = (byte) (value & 0xFF);
    }

    private synchronized void stopVpnInternal() {
        generation.incrementAndGet();
        ParcelFileDescriptor current = tun;
        tun = null;
        if (current != null) {
            try { current.close(); } catch (Exception ignored) {}
        }
        Thread w = worker;
        worker = null;
        if (w != null) w.interrupt();
        BlocklistStore.setVpnActive(this, false);
        stopForeground(true);
    }

    private void scheduleRecovery() {
        if (intentionalStop || !BlocklistStore.isProtectionEnabled(this)) return;
        mainHandler.postDelayed(() -> {
            if (!intentionalStop && BlocklistStore.isProtectionEnabled(this) && tun == null) {
                establishVpnAsync();
            }
        }, 1800L);
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        if (!intentionalStop && BlocklistStore.isProtectionEnabled(this) && tun == null) {
            scheduleRecovery();
        }
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onRevoke() {
        intentionalStop = true;
        BlocklistStore.setProtectionEnabled(this, false);
        stopVpnInternal();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (intentionalStop || !BlocklistStore.isProtectionEnabled(this)) {
            stopVpnInternal();
        } else {
            tun = null;
            BlocklistStore.setVpnActive(this, false);
            scheduleRecovery();
        }
        super.onDestroy();
    }
}
