# Thiết kế nghiên cứu DT065

Tệp này tóm tắt phần 2 và phần 3 của [báo cáo](../reports/DT065_BaoCaoCuoiKy_7Phan.docx). Kế hoạch ban đầu chỉ gồm Semgrep và OWASP ZAP. Sau đó đề tài thêm FindSecBugs, các mạng học sâu và dữ liệu MegaVul-Java, nên câu hỏi và giả thuyết dưới đây thay cho bản đầu.

## 1. Mục tiêu

Đo xem mỗi cách tiếp cận phát hiện được bao nhiêu lỗ hổng, cảnh báo giả bao nhiêu, và kết quả trên dữ liệu máy sinh còn giữ được đến đâu khi chuyển sang mã thật. Bốn mục tiêu cụ thể:

1. Chấm Semgrep và FindSecBugs trên đủ 2.740 ca của OWASP Benchmark, chạy thử OWASP ZAP.
2. Cài lại năm mạng đọc chuỗi token trong [bài tổng quan của Liang và cộng sự](https://doi.org/10.1016/j.cose.2024.104098), chấm trên cùng tập Test với công cụ quét.
3. Xây dựng một mô hình ghép CNN với đặc trưng tĩnh và cảnh báo của Semgrep, rồi so với từng thành phần khi đứng riêng.
4. Tìm xem điểm số đến từ đâu, bằng cách che chuỗi hằng, giấu từng nhóm lỗi và che thử từng cụm token.

## 2. Câu hỏi nghiên cứu

- **RQ1:** Semgrep, FindSecBugs và năm mạng đọc chuỗi token do Liang tổng hợp cho kết quả ra sao trên OWASP Benchmark và trên MegaVul-Java?
- **RQ2:** Mô hình ghép CNN với đặc trưng tĩnh và cảnh báo của Semgrep có hơn từng thành phần riêng lẻ khi che chuỗi hằng, khi gặp nhóm lỗi chưa học và trên mã thật không?
- **RQ3:** Phép che thử token cho biết mô hình dựa vào phần nào của hàm khi đoán đúng và khi cảnh báo giả?

## 3. Giả thuyết

| | Nội dung | Kết quả (mục 5.5 của báo cáo) |
| --- | --- | --- |
| H1 | Các mạng học sâu vượt F1 0,95 trên OWASP Benchmark nhưng giảm mạnh khi che chuỗi hằng hoặc khi chuyển sang mã thật. Semgrep trên mã thật có Precision khá cao và Recall thấp. | Được xác nhận |
| H2 | Mô hình hai nhánh hơn mạng một nhánh và hơn SAST ở cả ba tình huống của RQ2, đồng thời huấn luyện trên CPU nhanh hơn BGRU và BLSTM. | Đúng một phần: trên mã thật chưa hơn MLP chỉ đọc đặc trưng tĩnh |
| H3 | Phép che thử chỉ ra được lời gọi API liên quan đến lỗi ở ca đoán đúng và lý giải được cảnh báo giả ở hàm đã vá. | Đúng một phần: mức thay đổi ở ca đoán đúng quá nhỏ để coi là bằng chứng mạnh |

## 4. Đối tượng và dữ liệu

- **Công cụ quét:** Semgrep 1.180.0, FindSecBugs 1.14.0 và OWASP ZAP 2.17.0 (chạy thử).
- **Mô hình học:** hồi quy logistic, LSTM, BLSTM, GRU, BGRU, CNN, MLP đọc đặc trưng tĩnh và hai biến thể của mô hình hai nhánh (CNN+SAST, CNN+SAST+W2V).

| Dữ liệu | Ban đầu | Sau làm sạch | Cách chia tập | Vai trò |
| --- | ---: | ---: | --- | --- |
| OWASP Benchmark Java 1.2 | 2.740 ca | 2.736 ca | Phân tầng theo nhóm CWE và nhãn | Dữ liệu chính, máy sinh |
| MegaVul-Java | 41.949 hàm | 37.824 hàm | Theo kho mã nguồn | Dữ liệu chính, mã dự án thật |
| Juliet Java 1.3 | 8.227 hàm | 4.751 hàm | Theo họ mẫu | Phép thử bổ sung |

Công cụ SAST được chấm trên đủ 2.740 ca; phần học máy dùng 2.736 ca. Nguồn, giấy phép và mã SHA-256 nằm ở [danh mục dữ liệu](dataset_manifest.md).

## 5. Quy trình

1. Bỏ chú thích, tách token, đổi tên biến và tên hàm nội bộ về dạng chung. Loại bản trùng và nhóm mâu thuẫn nhãn.
2. Chia tập với 5 seed. Một hàm, hoặc biến thể chỉ khác tên biến của nó, không nằm ở hai tập khác nhau.
3. Chạy công cụ quét và tính 18 đặc trưng tĩnh, trong đó hai đặc trưng lấy từ Semgrep.
4. Huấn luyện mọi mô hình với cùng cách chia, cùng tiền xử lý và cùng ngân sách huấn luyện. Từ điển và Word2Vec chỉ học trên Train.
5. Chọn ngưỡng theo F1 trên Validation, giữ nguyên ngưỡng khi chấm Test.

Với công cụ quét, một ca được tính là bị cảnh báo khi có ít nhất một phát hiện. Riêng Semgrep trên OWASP được chấm thêm cách chặt hơn, yêu cầu phát hiện đúng mã CWE của ca.

## 6. Chỉ số và kiểm định

- Precision, Recall, F1, tỷ lệ báo nhầm (FPR), AUROC, AUPRC. Công cụ quét trên OWASP có thêm điểm OWASP, bằng Recall trừ FPR.
- Điểm Brier và ECE cho độ tin cậy của xác suất.
- Paired Bootstrap 2.000 lần, hiệu chỉnh Holm, và kiểm định McNemar.

## 7. Phép thử giải thích kết quả

| Phép thử | Câu hỏi | Mục trong báo cáo |
| --- | --- | --- |
| Che chuỗi hằng (OWASP-Masked) | Mô hình có dựa vào chuỗi do bộ sinh mã chèn vào không? | 4.4 |
| Lược bỏ thành phần | Mỗi nhánh của mô hình ghép đóng góp bao nhiêu? | 4.7 |
| Giấu từng nhóm CWE (LOCO) | Mô hình có nhận ra nhóm lỗi chưa học không? | 4.8 |
| Huấn luyện trên OWASP, chấm trên Juliet | Mô hình có giữ được kết quả trên bộ máy sinh khác không? | 4.9 |
| Che thử từng cụm ba token | Token nào ảnh hưởng nhiều nhất đến dự đoán? | 4.11 |

## 8. Giới hạn

- ZAP mới ở mức chạy thử, chưa có bảng TP, FP đầy đủ nên không có Precision, Recall hay F1.
- Bootstrap, McNemar, LOCO và phép chuyển từ OWASP sang Juliet mới chạy trên một lần chia.
- OWASP-Masked còn 2 đến 4 ca Test trùng chuỗi với Train hoặc Validation ở mỗi seed, nên chỉ dùng để xem độ nhạy.
- Bài của Liang là bài tổng quan và không kèm mã. Đề tài cài lại năm mạng từ đầu và đối chiếu ở mức nhận định, xem [phiếu đối chiếu](paper_reproduction.md).
