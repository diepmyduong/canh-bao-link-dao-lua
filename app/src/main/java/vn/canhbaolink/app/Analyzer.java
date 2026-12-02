package vn.canhbaolink.app;

import java.net.IDN;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Bộ chấm điểm rủi ro cho đường link. Thuần Java, không phụ thuộc Android. */
public final class Analyzer {

    public static final int SAFE = 0, CAUTION = 1, DANGER = 2;

    public static final class Reason {
        public final String text; public final int level;
        Reason(String t, int l) { text = t; level = l; }
    }

    public static final class Result {
        public String url, host, official;
        public int score, level;
        public final List<Reason> reasons = new ArrayList<>();
    }

    static final String[][] OFFICIAL = {
        {"vietcombank.com.vn","Vietcombank"},{"vietinbank.vn","VietinBank"},{"bidv.com.vn","BIDV"},{"agribank.com.vn","Agribank"},
        {"techcombank.com","Techcombank"},{"techcombank.com.vn","Techcombank"},{"mbbank.com.vn","MB Bank"},{"acb.com.vn","ACB"},
        {"tpb.vn","TPBank"},{"vpbank.com.vn","VPBank"},{"sacombank.com.vn","Sacombank"},{"hdbank.com.vn","HDBank"},
        {"shb.com.vn","SHB"},{"vib.com.vn","VIB"},{"ocb.com.vn","OCB"},{"msb.com.vn","MSB"},{"seabank.com.vn","SeABank"},
        {"eximbank.com.vn","Eximbank"},{"lpbank.com.vn","LPBank"},{"momo.vn","MoMo"},{"zalopay.vn","ZaloPay"},{"vnpay.vn","VNPAY"},
        {"csgt.vn","Cục CSGT"},{"evn.com.vn","EVN"},{"evnspc.vn","EVN miền Nam"},{"evnhcmc.vn","EVN TP.HCM"},{"evnhanoi.vn","EVN Hà Nội"},{"evncpc.vn","EVN miền Trung"},{"evnnpc.vn","EVN miền Bắc"},{"vnpost.vn","VNPost"},{"viettel.vn","Viettel"},{"viettel.com.vn","Viettel"},{"viettelpost.com.vn","Viettel Post"},{"viettelmoney.vn","Viettel Money"},{"vinaphone.com.vn","VinaPhone"},
        {"mobifone.vn","MobiFone"},{"shopee.vn","Shopee"},{"shopeefood.vn","ShopeeFood"},{"lazada.vn","Lazada"},{"tiki.vn","Tiki"},{"zalo.me","Zalo"},
        {"google.com","Google"},{"facebook.com","Facebook"},{"youtube.com","YouTube"},{"tinnhiemmang.vn","Tín nhiệm mạng"},
        {"chongluadao.vn","Chống Lừa Đảo"},{"claude.ai","Claude"}
    };
    static final List<String> BRANDS = Arrays.asList("vietcombank","vietinbank","agribank","techcombank","mbbank","vpbank",
        "sacombank","hdbank","tpbank","seabank","eximbank","lpbank","vneid","dichvucong","dancu","dancuquocgia","bocongan",
        "congan","momo","zalopay","vnpay","shopee","lazada","viettel","mobifone","vinaphone","phatnguoi","csgt","baohiemxahoi",
        "bhxh","thuedientu","tongcucthue","evn","dienluc","bidv","vcb","acb","vib","msb","ocb","shb","gdt");
    static final List<String> VN_SUFFIX = Arrays.asList("quocgia","vietnam","vn","hotro","cskh","online","bank","app",
        "24h","pay","id","gov","mobile","digital","ebank","smart");
    static final List<String> BAD_TLD = Arrays.asList("top","xyz","cc","icu","buzz","click","online","site","shop","vip","live",
        "cyou","sbs","cfd","info","club","work","rest","monster","lol","pw","tk","ml","ga","cf","gq","asia","fun","space",
        "store","website","life","today");
    static final List<String> SHORT = Arrays.asList("bit.ly","tinyurl.com","cutt.ly","shorturl.at","rb.gy","is.gd","s.id",
        "tiny.cc","rebrand.ly","short.gy","t.ly","v.gd","ow.ly","bom.so","link1s.com","shorten.asia");
    static final List<String> BAITS = Arrays.asList("dang-nhap","dangnhap","login","xac-thuc","xacthuc","xac-minh","xacminh",
        "cap-nhat","capnhat","otp","hoan-tien","hoantien","nhan-qua","nhanqua","trung-thuong","khoa-tai-khoan","sinh-trac",
        "sinhtrachoc","verify","secure","phat-nguoi","kich-hoat");

    private static final Pattern URL_WITH_SCHEME = Pattern.compile("https?://[^\\s<>\"']+", Pattern.CASE_INSENSITIVE);
    private static final Pattern URL_BARE = Pattern.compile(
        "(?:[a-z0-9\\u00a1-\\uffff][a-z0-9\\u00a1-\\uffff-]{0,62}\\.)+[a-z\\u00a1-\\uffff]{2,}(?:[/?#][^\\s<>\"']*)?",
        Pattern.CASE_INSENSITIVE);

    private Analyzer() {}

    /** Tìm đường link đầu tiên trong một đoạn văn bản (tin nhắn SMS, Zalo...). */
    public static String findUrl(String text) {
        if (text == null) return null;
        text = text.trim();
        Matcher m = URL_WITH_SCHEME.matcher(text);
        String u = m.find() ? m.group() : null;
        if (u == null) { m = URL_BARE.matcher(text); if (m.find()) u = m.group(); }
        if (u == null) return null;
        u = u.replaceAll("[.,;:!?)\\]]+$", "");
        if (!u.toLowerCase(Locale.ROOT).startsWith("http://") && !u.toLowerCase(Locale.ROOT).startsWith("https://")) u = "https://" + u;
        return u;
    }

    public static String officialName(String h) {
        for (String[] o : OFFICIAL) if (h.equals(o[0]) || h.endsWith("." + o[0])) return o[1];
        if (h.equals("gov.vn") || h.endsWith(".gov.vn")) return "Cơ quan nhà nước (.gov.vn)";
        return null;
    }

    public static String normalizeHost(String host) {
        String h = host.toLowerCase(Locale.ROOT).trim();
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        try { h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT); } catch (Exception ignored) {}
        if (h.startsWith("www.")) h = h.substring(4);
        return h;
    }

    /** Phân tích một đoạn văn bản hoặc đường link. Trả về null nếu không có link. */
    public static Result analyze(String textOrUrl, Set<String> blocked) {
        String url = findUrl(textOrUrl);
        if (url == null) return null;
        boolean http = url.toLowerCase(Locale.ROOT).startsWith("http://");
        String rest = url.substring(url.indexOf("://") + 3);
        int cut = rest.length();
        for (char c : new char[]{'/', '?', '#'}) { int i = rest.indexOf(c); if (i >= 0 && i < cut) cut = i; }
        String authority = rest.substring(0, cut), path = rest.substring(cut);
        boolean at = authority.contains("@");
        if (at) authority = authority.substring(authority.lastIndexOf('@') + 1);
        int colon = authority.lastIndexOf(':');
        if (colon > 0 && !authority.contains("]")) authority = authority.substring(0, colon);
        Result r = analyzeHost(normalizeHost(authority), path.toLowerCase(Locale.ROOT), http, at, blocked);
        r.url = url;
        return r;
    }

    public static Result analyzeHost(String h, String path, boolean http, boolean at, Set<String> blocked) {
        Result r = new Result();
        r.host = h;
        String off = officialName(h);
        r.official = off;
        boolean reported = blocked != null && (blocked.contains(h) || parentIn(h, blocked));
        if (reported) add(r, 100, "Tên miền nằm trong danh sách lừa đảo đã được báo cáo.", DANGER);
        if (off != null && !reported) {
            r.reasons.add(new Reason("Đây là tên miền chính thức của " + off + ".", SAFE));
            r.reasons.add(new Reason("Vẫn nên mở ứng dụng chính thức thay vì bấm link trong tin nhắn.", SAFE));
            r.level = SAFE;
            return r;
        }
        if (h.contains("xn--")) add(r, 45, "Tên miền dùng ký tự đặc biệt trông giống chữ thường (\"chữ ma\") để đánh lừa mắt.", DANGER);
        if (h.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) add(r, 45, "Link dùng địa chỉ IP thay vì tên miền, trang thật không làm vậy.", DANGER);
        if (at) add(r, 35, "Link có ký tự @ để giấu địa chỉ thật.", DANGER);

        List<String> tokens = Arrays.asList(h.split("[.-]"));
        String flat = h.replaceAll("[.-]", ""), dflat = deconfuse(flat);
        String brand = null;
        for (String b : BRANDS) if (b.length() >= 6 && flat.contains(b)) { brand = b; break; }
        if (brand == null) for (String b : BRANDS) {
            if (tokens.contains(b)) { brand = b; break; }
            for (String t : tokens) if (t.startsWith(b) && VN_SUFFIX.contains(t.substring(b.length()))) { brand = b; break; }
            if (brand != null) break;
        }
        if (brand != null) {
            add(r, 60, "Tên miền chứa \"" + brand + "\" nhưng KHÔNG phải trang chính thức. Đây là dấu hiệu giả mạo phổ biến nhất.", DANGER);
        } else {
            String hit = null;
            outer:
            for (String b : BRANDS) {
                if (b.length() < 6) continue;
                if (dflat.contains(b)) { hit = b; break; }
                for (String t : tokens) if (t.length() >= 5 && lev(deconfuse(t), b) <= 2) { hit = b; break outer; }
            }
            if (hit != null) add(r, 55, "Tên miền gần giống \"" + hit + "\" (sai chính tả, tráo chữ) để nhái thương hiệu.", DANGER);
        }
        String tld = h.substring(h.lastIndexOf('.') + 1);
        if (BAD_TLD.contains(tld)) add(r, 25, "Đuôi tên miền \"." + tld + "\" rẻ, hay bị dùng cho trang lừa đảo.", CAUTION);
        if (SHORT.contains(h)) add(r, 30, "Đây là link rút gọn, che giấu trang đích thật.", CAUTION);
        if (path.matches(".*\\.apk(\\W.*)?$")) add(r, 70, "Link tải file .apk: cài ứng dụng ngoài CH Play có thể bị chiếm điện thoại, rút sạch tiền.", DANGER);
        for (String b : BAITS) if (path.contains(b) || h.contains(b)) {
            add(r, 20, "Có từ khoá dụ dỗ \"" + b + "\" (đăng nhập, xác thực, nhận quà...).", CAUTION); break;
        }
        if (http) add(r, 10, "Trang không mã hoá (http), không an toàn để nhập thông tin.", CAUTION);
        if (h.split("\\.").length >= 5) add(r, 15, "Tên miền có quá nhiều tầng, thường dùng để ngụy trang.", CAUTION);
        if (r.reasons.isEmpty())
            r.reasons.add(new Reason("Không thấy dấu hiệu lừa đảo rõ ràng, nhưng đây không phải trang chính thức trong danh sách.", CAUTION));
        r.level = r.score >= 50 ? DANGER : CAUTION;
        return r;
    }

    /** Dùng cho bộ lọc DNS: chỉ chặn khi rất chắc chắn (điểm >= 80), để tránh làm hỏng app hợp pháp. */
    public static boolean shouldBlockDomain(String host, Set<String> blocked) {
        String h = normalizeHost(host);
        if (h.isEmpty() || !h.contains(".")) return false;
        if (blocked != null && (blocked.contains(h) || parentIn(h, blocked))) return true;
        if (officialName(h) != null) return false;
        return analyzeHost(h, "", false, false, Collections.emptySet()).score >= 80;
    }

    private static boolean parentIn(String h, Set<String> set) {
        int i = h.indexOf('.');
        while (i >= 0) { String p = h.substring(i + 1); if (set.contains(p)) return true; i = h.indexOf('.', i + 1); }
        return false;
    }

    private static void add(Result r, int p, String t, int l) { r.score += p; r.reasons.add(new Reason(t, l)); }

    static String deconfuse(String s) {
        return s.replace("rn", "m").replace("vv", "w").replace('0', 'o').replace('1', 'l')
                .replace('3', 'e').replace('5', 's').replace('4', 'a');
    }

    static int lev(String a, String b) {
        int[] prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++)
                cur[j] = Math.min(Math.min(prev[j] + 1, cur[j - 1] + 1), prev[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1));
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }
}
