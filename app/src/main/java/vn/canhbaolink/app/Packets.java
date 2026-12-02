package vn.canhbaolink.app;

/** Đọc/ghi gói IPv4 + UDP + DNS tối giản cho bộ lọc DNS. Thuần Java. */
public final class Packets {
    private Packets() {}

    /** Thông tin một gói UDP IPv4 đọc được từ thiết bị tun. */
    public static final class Udp {
        public byte[] srcIp = new byte[4], dstIp = new byte[4];
        public int srcPort, dstPort, payloadOff, payloadLen;
    }

    /** Trả về null nếu không phải gói UDP IPv4 hợp lệ. */
    public static Udp parseUdp(byte[] p, int len) {
        if (len < 28 || (p[0] >> 4 & 0xF) != 4) return null;
        int ihl = (p[0] & 0xF) * 4;
        if (ihl < 20 || len < ihl + 8 || (p[9] & 0xFF) != 17) return null;
        int total = u16(p, 2);
        if (total > len) return null;
        Udp u = new Udp();
        System.arraycopy(p, 12, u.srcIp, 0, 4);
        System.arraycopy(p, 16, u.dstIp, 0, 4);
        u.srcPort = u16(p, ihl);
        u.dstPort = u16(p, ihl + 2);
        int udpLen = u16(p, ihl + 4);
        u.payloadOff = ihl + 8;
        u.payloadLen = Math.min(udpLen - 8, total - ihl - 8);
        if (u.payloadLen <= 0) return null;
        return u;
    }

    /** Đóng gói payload thành gói IPv4/UDP (checksum UDP = 0, hợp lệ với IPv4). */
    public static byte[] buildUdp(byte[] src, byte[] dst, int sport, int dport, byte[] payload, int off, int plen) {
        int total = 28 + plen;
        byte[] b = new byte[total];
        b[0] = 0x45; put16(b, 2, total); b[6] = 0x40; b[8] = 64; b[9] = 17;
        System.arraycopy(src, 0, b, 12, 4);
        System.arraycopy(dst, 0, b, 16, 4);
        put16(b, 10, checksum(b, 0, 20));
        put16(b, 20, sport); put16(b, 22, dport); put16(b, 24, 8 + plen);
        System.arraycopy(payload, off, b, 28, plen);
        return b;
    }

    /** Lấy tên miền trong câu hỏi DNS đầu tiên, vd "vneid-capnhat.top". */
    public static String queryName(byte[] d, int off, int len) {
        if (len < 17) return null;
        int qd = u16(d, off + 4);
        if (qd < 1) return null;
        StringBuilder sb = new StringBuilder();
        int i = off + 12, end = off + len;
        while (i < end) {
            int l = d[i] & 0xFF;
            if (l == 0) break;
            if ((l & 0xC0) != 0 || i + 1 + l > end) return null;
            if (sb.length() > 0) sb.append('.');
            for (int k = 0; k < l; k++) sb.append((char) (d[i + 1 + k] & 0xFF));
            i += 1 + l;
            if (sb.length() > 253) return null;
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    /** Tạo câu trả lời DNS "không tồn tại" (NXDOMAIN) cho câu hỏi bị chặn. */
    public static byte[] nxdomain(byte[] d, int off, int len) {
        // Giữ header + phần câu hỏi đầu tiên, bỏ các phần còn lại.
        int i = off + 12, end = off + len;
        while (i < end && (d[i] & 0xFF) != 0) i += 1 + (d[i] & 0xFF);
        int qEnd = Math.min(i + 5, end);
        byte[] r = new byte[qEnd - off];
        System.arraycopy(d, off, r, 0, r.length);
        r[2] = (byte) (0x80 | (r[2] & 0x79));   // QR=1, giữ opcode + RD
        r[3] = (byte) 0x83;                      // RA=1, RCODE=3
        put16(r, 4, 1); put16(r, 6, 0); put16(r, 8, 0); put16(r, 10, 0);
        return r;
    }

    static int u16(byte[] b, int i) { return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF); }
    static void put16(byte[] b, int i, int v) { b[i] = (byte) (v >> 8); b[i + 1] = (byte) v; }
    static int checksum(byte[] b, int off, int len) {
        long s = 0;
        for (int i = off; i < off + len; i += 2) s += u16(b, i);
        while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
        return (int) (~s & 0xFFFF);
    }
}
