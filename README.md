# Cảnh Báo Link (Android)

App phát hiện và chặn link giả mạo ngân hàng, VNeID, công an, điện lực, sàn TMĐT.

## 3 lớp bảo vệ
1. **Kiểm tra khi bấm link**: app đăng ký làm "trình duyệt mặc định". Mỗi link được chấm điểm rủi ro; link chính thức chuyển ngay sang Chrome, link nguy hiểm hiện màn hình cảnh báo đỏ.
2. **Chặn trong mọi app (Zalo, Messenger…)**: VPN cục bộ chỉ lọc DNS. Tên miền lừa đảo bị trả về "không tồn tại" và hiện thông báo. Ngưỡng chặn cao (điểm ≥ 80) để không làm hỏng app hợp pháp.
3. **Chia sẻ để kiểm tra**: chia sẻ tin nhắn/link vào app.

## Bộ chấm điểm (`Analyzer.java`)
Danh sách tên miền chính thức, danh sách đen (assets/blocklist.txt + báo cáo của người dùng), phát hiện tên thương hiệu trong tên miền giả, tên miền nhái (sai chính tả, "chữ ma"/punycode), đuôi tên miền rẻ, link rút gọn, file .apk, từ khoá dụ dỗ, địa chỉ IP.

## Hệ thống săn dữ liệu (`pipeline/`, chạy tự động 3 giờ/lần trên GitHub Actions)
1. **Nguồn công khai**: Phishing.Database, OpenPhish Community, URLhaus, phishunt.io, Chống Lừa Đảo (nếu còn hoạt động).
2. **Săn qua Certificate Transparency**: hỏi crt.sh theo ~30 từ khoá thương hiệu VN + đọc trực tiếp các CT log (RFC 6962) để bắt tên miền nhái vừa xin chứng chỉ SSL, thường là trước khi tin nhắn lừa đảo được gửi đi.
3. **Tên miền mới đăng ký** (whoisds.com, 2 ngày gần nhất) lọc theo dấu hiệu nhái thương hiệu.
4. **Báo cáo cộng đồng** qua GitHub Issues (biểu mẫu "Báo cáo link lừa đảo"); app có nút mở sẵn biểu mẫu.
5. **AI**: sàng lọc nhanh hàng loạt tên miền, rồi mở trang (chỉ HTML, không chạy JS) và kết luận lừa đảo / đáng ngờ / hợp pháp. Mặc định dùng GitHub Models miễn phí; thêm secret `ANTHROPIC_API_KEY` để dùng Claude. Kết luận "lừa đảo" với độ tin ≥ 0,8 được chặn ngay; "đáng ngờ" vào `review.md` chờ người duyệt.
6. Kết quả đăng lên nhánh `data`; app tải `blocklist.txt` 6 giờ/lần.

Duyệt tay: thêm tên miền vào `data/manual-block.txt` (chặn) hoặc `data/allow.txt` (gỡ nhầm).
Kiểm thử không cần mạng: `python pipeline/test_pipeline.py`.

## Build
Đẩy lên GitHub, workflow `.github/workflows/build.yml` tự build và đăng file `CanhBaoLink.apk` ở mục Releases.
Build tại máy: cài Android Studio, mở thư mục này, bấm Run.

## Việc tiếp theo
- Đồng bộ danh sách đen từ máy chủ (tinnhiemmang, Chống Lừa Đảo, báo cáo cộng đồng).
- Ký bản release và đăng Google Play.
- Bản iOS: DNS mã hoá (NEDNSSettingsManager) + Safari Web Extension + lọc SMS.
