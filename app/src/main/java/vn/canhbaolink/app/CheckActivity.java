package vn.canhbaolink.app;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Màn hình kiểm tra. Mở ra khi:
 *  - người dùng bấm một link (app được đặt làm trình duyệt mặc định),
 *  - người dùng "Chia sẻ" một link/tin nhắn vào app,
 *  - người dùng kiểm tra từ màn hình chính, hoặc bấm thông báo "đã chặn".
 * Link an toàn được chuyển ngay sang trình duyệt thật.
 */
public class CheckActivity extends Activity {
    public static final String EXTRA_TEXT = "vn.canhbaolink.TEXT";
    public static final String EXTRA_FROM_BLOCK = "vn.canhbaolink.FROM_BLOCK";

    private boolean armed;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent in = getIntent();
        String raw = null;
        boolean fromClick = false;
        if (Intent.ACTION_VIEW.equals(in.getAction()) && in.getData() != null) {
            raw = in.getData().toString();
            fromClick = true;
        } else if (Intent.ACTION_SEND.equals(in.getAction())) {
            raw = in.getStringExtra(Intent.EXTRA_TEXT);
        } else {
            raw = in.getStringExtra(EXTRA_TEXT);
        }
        Analyzer.Result r = Analyzer.analyze(raw, Store.blocked(this));
        if (r == null) {
            Toast.makeText(this, "Không tìm thấy đường link nào.", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        if (fromClick && r.level == Analyzer.SAFE) {
            Toast.makeText(this, "✓ Trang chính thức: " + r.official, Toast.LENGTH_SHORT).show();
            Browsers.open(this, r.url);
            finish();
            return;
        }
        show(r, fromClick || in.getBooleanExtra(EXTRA_FROM_BLOCK, false));
    }

    private void show(Analyzer.Result r, boolean wasOpening) {
        int bg, ink;
        String title, sub;
        if (r.level == Analyzer.DANGER) {
            bg = Ui.RED_BG; ink = Ui.RED_INK;
            title = "NGUY HIỂM: KHÔNG MỞ"; sub = "Rất có thể là trang lừa đảo.";
        } else if (r.level == Analyzer.CAUTION) {
            bg = Ui.YEL_BG; ink = Ui.YEL_INK;
            title = "CẨN THẬN"; sub = "Chưa xác định được. Đừng nhập mật khẩu, mã OTP.";
        } else {
            bg = Ui.OK_BG; ink = Ui.OK_INK;
            title = "Trang chính thức"; sub = "Tên miền khớp với " + r.official + ".";
        }

        LinearLayout root = Ui.column(this);
        int p = Ui.dp(this, 20);
        root.setPadding(p, p, p, p);
        root.setBackgroundColor(Ui.BG);

        TextView sign = Ui.text(this, r.level == Analyzer.DANGER ? "⛔" : r.level == Analyzer.CAUTION ? "⚠️" : "✅", 56, ink, false);
        sign.setGravity(Gravity.CENTER);
        TextView t = Ui.text(this, title, 28, ink, true);
        t.setGravity(Gravity.CENTER);
        TextView host = Ui.text(this, r.host, 18, Ui.INK, true);
        host.setGravity(Gravity.CENTER);
        TextView s = Ui.text(this, sub, 16, Ui.INK, false);
        s.setGravity(Gravity.CENTER);
        root.addView(Ui.card(this, bg, sign, t, host, s));

        TextView why = Ui.text(this, "Vì sao?", 18, Ui.INK, true);
        root.addView(why, Ui.gap(this, 20));
        for (Analyzer.Reason re : r.reasons) {
            String dot = re.level == Analyzer.DANGER ? "🔴 " : re.level == Analyzer.CAUTION ? "🟡 " : "🟢 ";
            root.addView(Ui.text(this, dot + re.text, 16, Ui.INK, false), Ui.gap(this, 8));
        }

        String todo = r.level == Analyzer.DANGER
                ? "Không mở, không nhập mật khẩu hay OTP, không cài ứng dụng. Xoá tin nhắn và bấm \"Báo cáo\" để cảnh báo người khác."
                : r.level == Analyzer.CAUTION
                ? "Đừng đăng nhập hay chuyển tiền qua link này. Gọi tổng đài chính thức của đơn vị được nhắc tới để hỏi lại."
                : "Kẻ gian vẫn có thể gọi điện giả danh. Không đọc mã OTP cho bất kỳ ai.";
        root.addView(Ui.card(this, Ui.CARD, Ui.text(this, "Nên làm gì?", 16, Ui.INK, true),
                Ui.text(this, todo, 16, Ui.INK, false)), Ui.gap(this, 16));

        root.addView(Ui.button(this, wasOpening ? "Quay lại an toàn" : "Xong", true, v -> finish()), Ui.gap(this, 20));

        if (r.level != Analyzer.SAFE) {
            root.addView(Ui.button(this, "Báo cáo link lừa đảo", false, v -> {
                Store.addMine(this, r.host);
                Toast.makeText(this, "Đã chặn " + r.host + " trên máy này. Gửi báo cáo để AI kiểm tra và cảnh báo mọi người.", Toast.LENGTH_LONG).show();
                Browsers.open(this, Store.reportUrl(r.url));
            }), Ui.gap(this, 10));
        }
        if (wasOpening || r.level == Analyzer.SAFE) {
            String label = r.level == Analyzer.SAFE ? "Mở trang" : "Vẫn mở (tôi hiểu rủi ro)";
            TextView open = Ui.text(this, label, 15, Ui.MUTE, false);
            open.setGravity(Gravity.CENTER);
            open.setPadding(0, Ui.dp(this, 14), 0, Ui.dp(this, 14));
            open.setOnClickListener(v -> {
                if (r.level == Analyzer.DANGER && !armed) {
                    armed = true;
                    ((TextView) v).setText("Bấm lần nữa nếu bạn THẬT SỰ muốn mở");
                    ((TextView) v).setTextColor(Ui.RED);
                    return;
                }
                Browsers.open(this, r.url);
                finish();
            });
            root.addView(open, Ui.gap(this, 6));
        }

        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(Ui.BG);
        sv.setFillViewport(true);
        sv.addView(root);
        setContentView(sv);
    }

    /** Mở màn hình kiểm tra cho một đoạn văn bản bất kỳ. */
    static void launch(android.content.Context c, String text, boolean fromBlock) {
        Intent i = new Intent(c, CheckActivity.class);
        i.putExtra(EXTRA_TEXT, text);
        i.putExtra(EXTRA_FROM_BLOCK, fromBlock);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        c.startActivity(i);
    }
}
