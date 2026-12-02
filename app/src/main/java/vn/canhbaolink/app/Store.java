package vn.canhbaolink.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Danh sách tên miền lừa đảo trên máy = danh sách đi kèm app
 *  + danh sách tải từ hệ thống săn tự động (cập nhật 6 giờ/lần)
 *  + những tên miền người dùng tự báo cáo.
 */
public final class Store {
    public static final String COMMUNITY_URL = "https://claude.ai/artifact/DVJ5PfHBYgYuXuMgJnFv83";
    private static final String PREF = "canhbaolink", KEY_MINE = "mine", KEY_UPDATED = "updated", KEY_COUNT = "count";
    private static final long REFRESH_MS = 6 * 3600_000L;
    private static volatile Set<String> cache;
    private static volatile boolean updating;

    private Store() {}

    public static Set<String> blocked(Context ctx) {
        Set<String> c = cache;
        if (c != null) return c;
        synchronized (Store.class) {
            if (cache != null) return cache;
            Set<String> s = new HashSet<>(200_000);
            try { readInto(ctx.getAssets().open("blocklist.txt"), s); } catch (Exception ignored) {}
            File f = remoteFile(ctx);
            if (f.exists()) try { readInto(new FileInputStream(f), s); } catch (Exception ignored) {}
            s.addAll(prefs(ctx).getStringSet(KEY_MINE, Collections.emptySet()));
            cache = Collections.unmodifiableSet(s);
            return cache;
        }
    }

    private static void readInto(InputStream in, Set<String> s) throws Exception {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim().toLowerCase(Locale.ROOT);
                if (!line.isEmpty() && !line.startsWith("#") && Analyzer.officialName(line) == null) s.add(line);
            }
        }
    }

    /** Tải danh sách mới nếu đã quá 6 giờ (hoặc force). Chạy nền, an toàn khi gọi nhiều lần. */
    public static void refreshAsync(Context ctx, boolean force, Runnable done) {
        Context app = ctx.getApplicationContext();
        long last = prefs(app).getLong(KEY_UPDATED, 0);
        if (updating || (!force && System.currentTimeMillis() - last < REFRESH_MS)) return;
        updating = true;
        new Thread(() -> {
            try {
                HttpURLConnection con = (HttpURLConnection) new URL(BuildConfig.DATA_URL).openConnection();
                con.setConnectTimeout(15000);
                con.setReadTimeout(60000);
                if (con.getResponseCode() == 200) {
                    File tmp = new File(app.getFilesDir(), "remote.tmp");
                    int lines = 0;
                    try (InputStream in = con.getInputStream(); OutputStream out = new FileOutputStream(tmp)) {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            out.write(buf, 0, n);
                            for (int i = 0; i < n; i++) if (buf[i] == '\n') lines++;
                        }
                    }
                    if (lines > 10 && tmp.renameTo(remoteFile(app))) {
                        prefs(app).edit().putLong(KEY_UPDATED, System.currentTimeMillis()).putInt(KEY_COUNT, lines).apply();
                        synchronized (Store.class) { cache = null; }
                    }
                }
                con.disconnect();
            } catch (Exception ignored) {
            } finally {
                updating = false;
                if (done != null) done.run();
            }
        }, "blocklist-update").start();
    }

    public static long lastUpdated(Context ctx) { return prefs(ctx).getLong(KEY_UPDATED, 0); }
    public static int remoteCount(Context ctx) { return prefs(ctx).getInt(KEY_COUNT, 0); }

    public static int mineCount(Context ctx) {
        return prefs(ctx).getStringSet(KEY_MINE, Collections.emptySet()).size();
    }

    public static synchronized void addMine(Context ctx, String host) {
        if (host == null || host.isEmpty() || Analyzer.officialName(host) != null) return;
        Set<String> s = new HashSet<>(prefs(ctx).getStringSet(KEY_MINE, Collections.emptySet()));
        s.add(host);
        prefs(ctx).edit().putStringSet(KEY_MINE, s).apply();
        cache = null;
    }

    /** Link mở biểu mẫu báo cáo công khai: AI của hệ thống sẽ tự kiểm tra và trả lời. */
    public static String reportUrl(String url) {
        String host = url;
        try { host = Uri.parse(url).getHost(); } catch (Exception ignored) {}
        return "https://github.com/" + BuildConfig.REPO + "/issues/new?template=bao-cao.yml"
                + "&title=" + Uri.encode("Báo cáo: " + host) + "&link=" + Uri.encode(url);
    }

    private static File remoteFile(Context ctx) { return new File(ctx.getFilesDir(), "remote-blocklist.txt"); }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }
}
