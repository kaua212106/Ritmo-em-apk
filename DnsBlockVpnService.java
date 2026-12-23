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
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.provider.Settings;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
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
    private static final int MAX_RECOVERIES = 5;

    private volatile boolean intentionalStop;
    private volatile boolean establishing;
    private volatile ParcelFileDescriptor tun;
    private volatile Thread worker;
    private long lastOverlayAt;
    private int recoveries;
    private long establishedAt;
    private DnsEngine engine;
    private ThreadPoolExecutor queries;
    private volatile List<List<DnsEngine.Upstream>> stages;
    private volatile long stagesAt;

    @Override
    public void onCreate() {
        super.onCreate();
        BlocklistStore.setVpnActive(this, false);
        queries = new ThreadPoolExecutor(16, 16, 30, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(128), new ThreadPoolExecutor.DiscardOldestPolicy());
        queries.allowCoreThreadTimeOut(true);
        engine = new DnsEngine(new DnsEngine.Rules() {
            @Override public String match(String domain) {
                return BlocklistStore.matchDomain(DnsBlockVpnService.this, domain);
            }
            @Override public boolean detectorEnabled() {
                return BlocklistStore.isDetectorEnabled(DnsBlockVpnService.this);
            }
            @Override public boolean blockerEnabled() {
                return BlocklistStore.isProtectionEnabled(DnsBlockVpnService.this);
            }
            @Override public void onDetected(String entry, String domain) {
                DetectionNotifier.detected(DnsBlockVpnService.this, entry);
            }
            @Override public void onBlocked(String entry, String domain) {
                showBlockedOverlay(domain);
            }
        }, this::upstreamStages);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();

        // Parar só quando detector E bloqueador estiverem desligados.
        if (ACTION_STOP.equals(action) || !BlocklistStore.isVpnNeeded(this)) {
            if (!ACTION_STOP.equals(action)) startInForeground();
            if (BlocklistStore.isVpnNeeded(this)) return START_STICKY;
            intentionalStop = true;
            stopVpnInternal();
            stopSelf();
            return START_NOT_STICKY;
        }

        intentionalStop = false;
        recoveries = 0;
        startInForeground();

        // Alterar lista ou modo não reconstrói a VPN: tudo é lido em tempo real.
        if (tun == null) establishVpnAsync();

        return START_STICKY;
    }

    private void startInForeground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    "Proteção do Ritmo",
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
                .setContentTitle(BlocklistStore.isProtectionEnabled(this)
                        ? "Ritmo protegendo sua navegação" : "Detector do Ritmo ativo")
                .setContentText("VPN local ativa • " + (BlocklistStore.isDetectorEnabled(this)
                        ? (BlocklistStore.isProtectionEnabled(this) ? "detector e bloqueador" : "apenas detecção")
                        : "apenas bloqueio"))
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
                    .setMtu(4096)
                    .addAddress(VPN_IPV4, 32)
                    .addDnsServer(DNS_IPV4)
                    .addRoute(DNS_IPV4, 32)
                    .allowFamily(OsConstants.AF_INET)
                    .allowFamily(OsConstants.AF_INET6)
                    .setBlocking(false);

            // Sem isto o Android 10+ trata a conexão como "limitada".
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false);
            // As consultas do próprio Ritmo saem direto pela rede, sem voltar à VPN.
            builder.addDisallowedApplication(getPackageName());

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
            establishedAt = SystemClock.elapsedRealtime();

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
            StructPollfd poll = new StructPollfd();
            poll.fd = localTun.getFileDescriptor();
            poll.events = (short) OsConstants.POLLIN;
            while (!intentionalStop && gen == generation.get()) {
                if (Os.poll(new StructPollfd[]{poll}, 500) == 0) continue;
                if ((poll.revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0) break;
                int len = in.read(packet);
                if (len <= 0) continue;
                byte[] copy = Arrays.copyOf(packet, len);
                // Uma consulta lenta não segura as demais.
                queries.execute(() -> {
                    byte[] response = processPacket(copy);
                    if (response == null || gen != generation.get()) return;
                    try {
                        synchronized (out) { out.write(response); }
                    } catch (IOException ignored) {}
                });
            }
        } catch (IOException | ErrnoException | RuntimeException ignored) {
        } finally {
            if (gen == generation.get() && !intentionalStop) {
                tun = null;
                try { localTun.close(); } catch (IOException ignored) {}
                BlocklistStore.setVpnActive(this, false);
                scheduleRecovery();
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
        byte[] dnsResponse = engine.handle(dnsQuery);
        if (dnsResponse == null) return null;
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
        byte[] dnsResponse = engine.handle(dnsQuery);
        if (dnsResponse == null) return null;
        return buildUdpIpv6Response(packet, srcPort, dnsResponse);
    }

    /** DNS da rede física; depois UDP, TCP e HTTPS de resolvedores públicos. */
    private synchronized List<List<DnsEngine.Upstream>> upstreamStages() {
        long now = SystemClock.elapsedRealtime();
        if (stages != null && now - stagesAt < 5000) return stages;

        List<DnsEngine.Upstream> system = new ArrayList<>();
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            Network network = cm == null ? null : cm.getActiveNetwork();
            NetworkCapabilities caps = network == null ? null : cm.getNetworkCapabilities(network);
            if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                LinkProperties lp = cm.getLinkProperties(network);
                if (lp != null) {
                    for (InetAddress dns : lp.getDnsServers()) {
                        system.add(DnsEngine.udp(new InetSocketAddress(dns, 53), 1100));
                    }
                }
            }
        } catch (Exception ignored) {}

        List<DnsEngine.Upstream> udp = new ArrayList<>();
        for (String ip : new String[]{"1.1.1.1", "8.8.8.8", "9.9.9.9"}) {
            udp.add(DnsEngine.udp(new InetSocketAddress(ip, 53), 1200));
        }
        List<DnsEngine.Upstream> secure = new ArrayList<>();
        secure.add(DnsEngine.tcp(new InetSocketAddress("1.1.1.1", 53), 1500));
        secure.add(DnsEngine.doh("https://1.1.1.1/dns-query", 2000));
        secure.add(DnsEngine.doh("https://8.8.8.8/dns-query", 2000));

        stages = Arrays.asList(system, udp, secure);
        stagesAt = now;
        return stages;
    }

    private synchronized void showBlockedOverlay(String domain) {
        if (!Settings.canDrawOverlays(this)) return;

        long now = System.currentTimeMillis();
        // Com "janela flutuante", o detector mostra a própria pergunta.
        if (BlocklistStore.isDetectorEnabled(this) && BlocklistStore.isWindowAlert(this)) return;
        if (now - lastOverlayAt < 8000) return;

        lastOverlayAt = now;

        try {
            Intent overlay = new Intent(this, BlockedOverlayService.class);
            overlay.putExtra(BlockedOverlayService.EXTRA_DOMAIN, domain);
            startService(overlay);
        } catch (Exception ignored) {}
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

    /** Tentativas limitadas e cada vez mais espaçadas: sem loop de reinício. */
    private void scheduleRecovery() {
        if (intentionalStop || !BlocklistStore.isVpnNeeded(this)) return;
        if (SystemClock.elapsedRealtime() - establishedAt > 60_000 && establishedAt > 0) recoveries = 0;
        establishedAt = 0;
        if (recoveries >= MAX_RECOVERIES || VpnService.prepare(this) != null) {
            // Desiste sem afetar a internet; abrir o Ritmo tenta novamente.
            intentionalStop = true;
            stopVpnInternal();
            DetectionNotifier.vpnStopped(this);
            stopSelf();
            return;
        }
        long delay = 2000L << recoveries++;
        mainHandler.postDelayed(() -> {
            if (!intentionalStop && BlocklistStore.isVpnNeeded(this) && tun == null) {
                establishVpnAsync();
            }
        }, delay);
    }

    @Override
    public void onRevoke() {
        intentionalStop = true;
        BlocklistStore.setProtectionEnabled(this, false);
        BlocklistStore.setDetectorEnabled(this, false);
        stopVpnInternal();
        DetectionNotifier.vpnStopped(this);
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        intentionalStop = true;
        mainHandler.removeCallbacksAndMessages(null);
        stopVpnInternal();
        queries.shutdownNow();
        engine.close();
        super.onDestroy();
    }
}
