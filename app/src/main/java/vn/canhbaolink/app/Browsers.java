package vn.canhbaolink.app;

import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.widget.Toast;

import java.util.List;

/** Mở link bằng trình duyệt thật (Chrome...), bỏ qua chính app này để không lặp vô hạn. */
public final class Browsers {
    private static final String[] PREFERRED = {
        "com.android.chrome", "com.sec.android.app.sbrowser", "com.coccoc.trinhduyet",
        "org.mozilla.firefox", "com.microsoft.emmx", "com.opera.browser", "com.brave.browser"
    };

    private Browsers() {}

    public static boolean open(Context ctx, String url) {
        Intent view = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        view.addCategory(Intent.CATEGORY_BROWSABLE);
        view.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PackageManager pm = ctx.getPackageManager();
        List<ResolveInfo> all = pm.queryIntentActivities(view, PackageManager.MATCH_ALL);
        String own = ctx.getPackageName(), pick = null;
        for (String p : PREFERRED)
            for (ResolveInfo ri : all)
                if (p.equals(ri.activityInfo.packageName)) { pick = p; break; }
        if (pick == null)
            for (ResolveInfo ri : all)
                if (!own.equals(ri.activityInfo.packageName)) { pick = ri.activityInfo.packageName; break; }
        if (pick == null) {
            Toast.makeText(ctx, "Không tìm thấy trình duyệt nào trên máy.", Toast.LENGTH_LONG).show();
            return false;
        }
        view.setPackage(pick);
        try { ctx.startActivity(view); return true; }
        catch (ActivityNotFoundException e) {
            Toast.makeText(ctx, "Không mở được trình duyệt.", Toast.LENGTH_LONG).show();
            return false;
        }
    }
}
