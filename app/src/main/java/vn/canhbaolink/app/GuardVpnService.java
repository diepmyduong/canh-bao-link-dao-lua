package vn.canhbaolink.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Lớp chặn trong mọi ứng dụng (Zalo, Messenger, SMS...): một "VPN" chạy ngay trên máy,
 * chỉ nhận các câu hỏi DNS. Tên miền lừa đảo bị trả lời "không tồn tại" và người dùng
 * nhận thông báo; mọi thứ khác được hỏi tiếp lên máy chủ DNS 1.1.1.1. Không dữ liệu nào
 * rời khỏi máy ngoài câu hỏi DNS thông thường.
 */
public class GuardVpnService extends VpnService implements Runnable {
    public static final String ACTION_STOP = "vn.canhbaolink.STOP";
    static volatile boolean running;

    private static final String TUN_IP = "10.111.222.1", DNS_IP = "10.111.222.2";
    private static final String[] UPSTREAM = {"1.1.1.1", "8.8.8.8"};
    private static final String CH_BLOCK = "blocked";

    private ParcelFileDescriptor tun;
    private Thread worker;
    private ExecutorService pool;
    private FileOutputStream out;
    private final Map<String, Long> lastNotified = new ConcurrentHashMap<>();

    static void start(Context c) { c.startService(new Intent(c, GuardVpnService.class)); }
    static void stop(Context c) { c.startService(new Intent(c, GuardVpnService.class).setAction(ACTION_STOP)); }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) { shutdown(); stopSelf(); return START_NOT_STICKY; }
        if (tun != null) return START_STICKY;
        try {
            Builder b = new Builder()
                    .setSession("Cảnh Báo Link")
                    .addAddress(TUN_IP, 32)
                    .addDnsServer(DNS_IP)
                    .addRoute(DNS_IP, 32)
                    .setBlocking(true);
            try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) {}
            tun = b.establish();
        } catch (Exception e) { tun = null; }
        if (tun == null) { stopSelf(); return START_NOT_STICKY; }
        out = new FileOutputStream(tun.getFileDescriptor());
        pool = Executors.newFixedThreadPool(4);
        running = true;
        Store.refreshAsync(this, false, null);
        worker = new Thread(this, "dns-guard");
        worker.start();
        return START_STICKY;
    }

    @Override
    public void run() {
        byte[] buf = new byte[32767];
        byte[] dnsIp = ip(DNS_IP);
        int count = 0;
        try (FileInputStream in = new FileInputStream(tun.getFileDescriptor())) {
            while (running) {
                int n = in.read(buf);
                if (n <= 0) continue;
                if (++count % 2000 == 0) Store.refreshAsync(this, false, null);
                Packets.Udp u = Packets.parseUdp(buf, n);
                if (u == null || u.dstPort != 53 || !same(u.dstIp, dnsIp)) continue;
                byte[] q = new byte[u.payloadLen];
                System.arraycopy(buf, u.payloadOff, q, 0, u.payloadLen);
                String name = Packets.queryName(q, 0, q.length);
                if (name != null && Analyzer.shouldBlockDomain(name, Store.blocked(this))) {
                    byte[] nx = Packets.nxdomain(q, 0, q.length);
                    write(Packets.buildUdp(u.dstIp, u.srcIp, 53, u.srcPort, nx, 0, nx.length));
                    notifyBlocked(Analyzer.normalizeHost(name));
                } else {
                    pool.execute(() -> forward(u, q));
                }
            }
        } catch (Exception ignored) {
        } finally { running = false; }
    }

    private void forward(Packets.Udp u, byte[] q) {
        for (String up : UPSTREAM) {
            try (DatagramSocket s = new DatagramSocket()) {
                protect(s);
                s.setSoTimeout(4000);
                s.send(new DatagramPacket(q, q.length, InetAddress.getByName(up), 53));
                byte[] r = new byte[4096];
                DatagramPacket resp = new DatagramPacket(r, r.length);
                s.receive(resp);
                write(Packets.buildUdp(u.dstIp, u.srcIp, 53, u.srcPort, r, 0, resp.getLength()));
                return;
            } catch (Exception ignored) { }
        }
    }

    private synchronized void write(byte[] pkt) {
        try { if (out != null) out.write(pkt); } catch (Exception ignored) {}
    }

    private void notifyBlocked(String host) {
        long now = System.currentTimeMillis();
        Long last = lastNotified.get(host);
        if (last != null && now - last < 15000) return;
        lastNotified.put(host, now);
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm.getNotificationChannel(CH_BLOCK) == null)
            nm.createNotificationChannel(new NotificationChannel(CH_BLOCK, "Đã chặn trang lừa đảo", NotificationManager.IMPORTANCE_HIGH));
        Intent i = new Intent(this, CheckActivity.class)
                .putExtra(CheckActivity.EXTRA_TEXT, "https://" + host)
                .putExtra(CheckActivity.EXTRA_FROM_BLOCK, true)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pi = PendingIntent.getActivity(this, host.hashCode(), i,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CH_BLOCK)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle("⛔ Đã chặn trang lừa đảo")
                .setContentText(host + " — bấm để xem chi tiết")
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build();
        try { nm.notify(host.hashCode(), n); } catch (SecurityException ignored) {}
    }

    private void shutdown() {
        running = false;
        try { if (tun != null) tun.close(); } catch (Exception ignored) {}
        tun = null;
        out = null;
        if (pool != null) pool.shutdownNow();
        if (worker != null) worker.interrupt();
    }

    @Override public void onRevoke() { shutdown(); super.onRevoke(); }
    @Override public void onDestroy() { shutdown(); super.onDestroy(); }

    private static byte[] ip(String s) {
        String[] p = s.split("\\.");
        return new byte[]{(byte) Integer.parseInt(p[0]), (byte) Integer.parseInt(p[1]),
                (byte) Integer.parseInt(p[2]), (byte) Integer.parseInt(p[3])};
    }
    private static boolean same(byte[] a, byte[] b) {
        for (int i = 0; i < 4; i++) if (a[i] != b[i]) return false;
        return true;
    }
}
