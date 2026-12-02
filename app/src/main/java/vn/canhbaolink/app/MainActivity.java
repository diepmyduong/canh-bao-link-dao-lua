package vn.canhbaolink.app;

import android.Manifest;
import android.app.Activity;
import android.app.role.RoleManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Màn hình chính: kiểm tra link thủ công và bật 2 lớp bảo vệ. */
public class MainActivity extends Activity {
    private static final int REQ_VPN = 1, REQ_ROLE = 2, REQ_NOTI = 3;
    private TextView browserState, guardState, dataState;
    private Button browserBtn, guardBtn;
    private EditText input;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = Ui.column(this);
        int p = Ui.dp(this, 20);
        root.setPadding(p, p, p, Ui.dp(this, 40));
        root.setBackgroundColor(Ui.BG);

        View tape = new View(this);
        tape.setBackgroundColor(Ui.YEL);
        root.addView(tape, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, Ui.dp(this, 8)));

        root.addView(Ui.text(this, "Cảnh Báo Link", 30, Ui.INK, true), Ui.gap(this, 16));
        root.addView(Ui.text(this, "Phát hiện và chặn link giả mạo ngân hàng, VNeID, công an, điện lực… trước khi bạn mở.", 16, Ui.MUTE, false), Ui.gap(this, 6));

        // 1. Kiểm tra thủ công
        input = new EditText(this);
        input.setHint("Dán link hoặc cả tin nhắn vào đây");
        input.setMinLines(3);
        input.setGravity(Gravity.TOP);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_VARIATION_URI);
        input.setTextSize(16);
        input.setBackground(Ui.round(this, Ui.BG, 0xFFD5D7DD, 12));
        input.setPadding(p / 2 + 4, p / 2 + 4, p / 2 + 4, p / 2 + 4);
        root.addView(input, Ui.gap(this, 20));
        root.addView(Ui.button(this, "Kiểm tra ngay", true, v -> {
            String s = input.getText().toString();
            if (Analyzer.findUrl(s) == null) { input.setError("Không thấy đường link nào"); return; }
            CheckActivity.launch(this, s, false);
        }), Ui.gap(this, 10));

        // 2. Lớp bảo vệ
        root.addView(Ui.text(this, "Bật bảo vệ tự động", 20, Ui.INK, true), Ui.gap(this, 28));

        browserState = Ui.text(this, "", 15, Ui.MUTE, false);
        browserBtn = Ui.button(this, "Bật", false, v -> askBrowserRole());
        root.addView(Ui.card(this, Ui.CARD,
                Ui.text(this, "① Kiểm tra mỗi khi bấm link", 17, Ui.INK, true),
                Ui.text(this, "Đặt Cảnh Báo Link làm \"trình duyệt mặc định\". Mỗi khi bạn bấm link trong SMS, email, Facebook, app sẽ kiểm tra trước rồi mới mở bằng Chrome.", 15, Ui.INK, false),
                browserState, browserBtn), Ui.gap(this, 12));

        guardState = Ui.text(this, "", 15, Ui.MUTE, false);
        guardBtn = Ui.button(this, "Bật", false, v -> toggleGuard());
        root.addView(Ui.card(this, Ui.CARD,
                Ui.text(this, "② Chặn trang lừa đảo trong Zalo, Messenger…", 17, Ui.INK, true),
                Ui.text(this, "Link bấm trong Zalo thường mở ngay trong Zalo, không qua trình duyệt. Lớp này chặn tên miền lừa đảo ở mọi ứng dụng. Điện thoại sẽ hiện biểu tượng chìa khoá VPN: đó là bộ lọc chạy ngay trên máy, không gửi dữ liệu của bạn đi đâu.", 15, Ui.INK, false),
                guardState, guardBtn), Ui.gap(this, 12));

        root.addView(Ui.card(this, Ui.CARD,
                Ui.text(this, "③ Kiểm tra từ tin nhắn", 17, Ui.INK, true),
                Ui.text(this, "Nhấn giữ tin nhắn hoặc link → Chia sẻ → chọn Cảnh Báo Link.", 15, Ui.INK, false)), Ui.gap(this, 12));

        // 3. Cộng đồng
        root.addView(Ui.text(this, "Cộng đồng", 20, Ui.INK, true), Ui.gap(this, 28));
        dataState = Ui.text(this, "", 15, Ui.MUTE, false);
        root.addView(dataState, Ui.gap(this, 8));
        root.addView(Ui.button(this, "Cập nhật danh sách ngay", false, v -> {
            dataState.setText("Đang tải danh sách mới…");
            Store.refreshAsync(this, true, () -> runOnUiThread(this::refresh));
        }), Ui.gap(this, 10));
        root.addView(Ui.button(this, "Báo cáo link lừa đảo", false,
                v -> Browsers.open(this, "https://github.com/" + BuildConfig.REPO + "/issues/new?template=bao-cao.yml")), Ui.gap(this, 10));
        root.addView(Ui.text(this, "Báo cáo được AI kiểm tra trong vài phút; link lừa đảo được xác nhận sẽ bị chặn trên máy của mọi người dùng.", 14, Ui.MUTE, false), Ui.gap(this, 6));
        root.addView(Ui.text(this, "Lỡ bấm link hoặc lỡ nhập thông tin? Gọi ngay tổng đài in sau thẻ ngân hàng để khoá tài khoản, gỡ app lạ, đổi mật khẩu và báo công an (113).", 15, Ui.MUTE, false), Ui.gap(this, 16));

        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(Ui.BG);
        sv.addView(root);
        setContentView(sv);

        Store.refreshAsync(this, false, () -> runOnUiThread(this::refresh));
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTI);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private void refresh() {
        boolean isBrowser = isDefaultBrowser();
        browserState.setText(isBrowser ? "✅ Đang bật" : "Chưa bật");
        browserBtn.setText(isBrowser ? "Đổi trong Cài đặt" : "Bật");
        boolean on = GuardVpnService.running;
        guardState.setText(on ? "✅ Đang bật" + mineText() : "Chưa bật");
        guardBtn.setText(on ? "Tắt" : "Bật");
        long up = Store.lastUpdated(this);
        dataState.setText(up == 0
                ? "Danh sách chặn: bản đi kèm app (chưa tải bản mới)."
                : "Danh sách chặn: " + String.format(java.util.Locale.ROOT, "%,d", Store.remoteCount(this)).replace(',', '.')
                  + " tên miền · cập nhật " + android.text.format.DateUtils.getRelativeTimeSpanString(up));
    }

    private String mineText() {
        int n = Store.mineCount(this);
        return n > 0 ? " · " + n + " tên miền bạn đã báo cáo" : "";
    }

    private boolean isDefaultBrowser() {
        if (Build.VERSION.SDK_INT >= 29) {
            RoleManager rm = getSystemService(RoleManager.class);
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER)) return rm.isRoleHeld(RoleManager.ROLE_BROWSER);
        }
        Intent i = new Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com"));
        android.content.pm.ResolveInfo ri = getPackageManager().resolveActivity(i, PackageManager.MATCH_DEFAULT_ONLY);
        return ri != null && getPackageName().equals(ri.activityInfo.packageName);
    }

    private void askBrowserRole() {
        if (Build.VERSION.SDK_INT >= 29) {
            RoleManager rm = getSystemService(RoleManager.class);
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_BROWSER) && !rm.isRoleHeld(RoleManager.ROLE_BROWSER)) {
                try { startActivityForResult(rm.createRequestRoleIntent(RoleManager.ROLE_BROWSER), REQ_ROLE); return; }
                catch (Exception ignored) {}
            }
        }
        try { startActivity(new Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)); }
        catch (Exception e) { startActivity(new Intent(Settings.ACTION_SETTINGS)); }
    }

    private void toggleGuard() {
        if (GuardVpnService.running) {
            GuardVpnService.stop(this);
            guardBtn.postDelayed(this::refresh, 400);
            return;
        }
        Intent prep = VpnService.prepare(this);
        if (prep != null) startActivityForResult(prep, REQ_VPN);
        else onActivityResult(REQ_VPN, RESULT_OK, null);
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        if (req == REQ_VPN && res == RESULT_OK) {
            GuardVpnService.start(this);
            guardBtn.postDelayed(this::refresh, 600);
        }
    }

}
