package vn.canhbaolink.app;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Vài hàm dựng giao diện bằng code, để app không phụ thuộc thư viện ngoài. */
final class Ui {
    static final int INK = 0xFF15161A, MUTE = 0xFF5B5E66, BG = 0xFFFFFFFF, CARD = 0xFFF3F4F6;
    static final int RED = 0xFFD62839, RED_BG = 0xFFFDECEE, RED_INK = 0xFF8A1020;
    static final int YEL = 0xFFFFCC00, YEL_BG = 0xFFFFF7D1, YEL_INK = 0xFF6B5200;
    static final int OK = 0xFF0B8A6F, OK_BG = 0xFFE3F6F0, OK_INK = 0xFF05584A;

    private Ui() {}

    static int dp(Context c, float v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, c.getResources().getDisplayMetrics());
    }

    static TextView text(Context c, String s, float sp, int color, boolean bold) {
        TextView t = new TextView(c);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.2f);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    static GradientDrawable round(Context c, int fill, int stroke, int radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(c, radiusDp));
        if (stroke != 0) g.setStroke(dp(c, 2), stroke);
        return g;
    }

    static Button button(Context c, String s, boolean primary, View.OnClickListener l) {
        Button b = new Button(c);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(17);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(primary ? Color.WHITE : INK);
        b.setBackground(round(c, primary ? INK : BG, INK, 12));
        b.setMinHeight(dp(c, 52));
        b.setPadding(dp(c, 16), 0, dp(c, 16), 0);
        b.setOnClickListener(l);
        return b;
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout.LayoutParams gap(Context c, int topDp) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(c, topDp);
        return p;
    }

    static View card(Context c, int bg, View... kids) {
        LinearLayout l = column(c);
        l.setBackground(round(c, bg, 0, 16));
        int p = dp(c, 16);
        l.setPadding(p, p, p, p);
        boolean first = true;
        for (View k : kids) { l.addView(k, gap(c, first ? 0 : 10)); first = false; }
        return l;
    }

    static TextView badge(Context c, String s, int fill, int ink) {
        TextView t = text(c, s, 15, ink, true);
        t.setBackground(round(c, fill, 0, 99));
        t.setPadding(dp(c, 12), dp(c, 4), dp(c, 12), dp(c, 4));
        t.setGravity(Gravity.CENTER);
        return t;
    }
}
