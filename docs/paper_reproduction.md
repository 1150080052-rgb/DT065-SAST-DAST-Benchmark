# Phiếu đọc và đối chiếu bài Liang et al. (2025)

## Bài báo nói gì?

Liang và cộng sự tổng hợp các cách dùng học sâu để phát hiện lỗ hổng từ mã nguồn. Đề tài DT065 tham khảo phần biểu diễn mã dưới dạng chuỗi token. Hình 4 minh họa các bước xử lý và đưa chuỗi token vào mô hình. Bảng 2 liệt kê phương pháp, cách biểu diễn và nguồn dữ liệu của từng nghiên cứu được dẫn. [Bài Liang et al.](https://doi.org/10.1016/j.cose.2024.104098)

Ở mục 3.1, kết quả BGRU tốt nhất trong nhóm mô hình được thử là kết quả của **SySeVR trên dữ liệu SARD và NVD**. Liang dẫn lại kết quả đó trong phần tổng quan. Trong DT065, các mô hình được triển khai trên dữ liệu Java của đề tài, với tập chia, ngưỡng và chỉ số của DT065. [Bài SySeVR](https://doi.org/10.1109/TDSC.2021.3051525)

## Năm điểm bài báo giúp giải thích

| Mục trong bài Liang | Ý chính | Liên hệ với DT065 |
| --- | --- | --- |
| 6.1.1 | Mô hình cần đủ dữ liệu có nhãn tốt. Khi ít mẫu có lỗi, mô hình dễ bỏ sót lớp này. | MegaVul-Java chỉ có khoảng 6% mẫu có nhãn lỗi sau làm sạch. Xem thêm Precision, Recall và F1 khi đọc kết quả. |
| 6.1.2 | Khó giải thích vì sao mô hình dự đoán một đoạn mã có lỗi. | Thử che token để quan sát điểm dự đoán thay đổi ra sao. Đọc thêm ngữ cảnh mã để giải thích kết quả. |
| 6.1.3 | Kết quả có thể giảm khi gặp ngôn ngữ hoặc nhóm lỗi khác với dữ liệu đã học. | So sánh mức hiệu năng trên OWASP và mã dự án MegaVul-Java. Phạm vi thực nghiệm của DT065 là mã Java. |
| 6.1.4 | Biểu diễn thêm thông tin có thể làm tăng thời gian và tài nguyên xử lý. | Đọc riêng thời gian quét công cụ và thời gian huấn luyện trong các bảng kết quả. |
| 3.3 | Chuỗi token có thể bỏ mất thông tin về luồng điều khiển và luồng dữ liệu của chương trình. | So sánh mô hình chỉ dùng token với mô hình kết hợp token và đặc trưng tĩnh. |

## Đề tài đã kiểm tra gì?

**Phần chính là so sánh công cụ trên cùng 2.740 ca OWASP Benchmark Java 1.2.** Mỗi ca được tính là có cảnh báo khi công cụ phát ít nhất một cảnh báo gắn với ca đó. Precision cho biết trong các ca bị báo có bao nhiêu ca mang nhãn có lỗi. Recall cho biết trong các ca mang nhãn có lỗi có bao nhiêu ca bị báo. F1 tóm tắt hai chỉ số này. [Bảng dữ liệu công cụ](../results/feature_table_v3_fsb.csv)

| Công cụ | Báo đúng (TP) | Báo nhầm (FP) | Bỏ sót (FN) | An toàn và không bị báo (TN) | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Semgrep | 1.273 | 560 | 142 | 765 | 69,45% | 89,96% | 0,7839 |
| FindSecBugs | 1.410 | 1.189 | 5 | 136 | 54,25% | 99,65% | 0,7025 |

FindSecBugs báo được nhiều ca có lỗi hơn và cũng báo nhầm nhiều hơn. Với Semgrep, khi yêu cầu cảnh báo khớp nhóm CWE ghi trong nhãn, F1 còn **0,7248**. Các số này tính ở mức ca kiểm thử. Bảng đối chiếu CWE và rà soát thủ công giúp làm rõ cảnh báo nào thực sự liên quan. [Bảng dữ liệu công cụ](../results/feature_table_v3_fsb.csv)

Ba lần đo Semgrep với cấu hình `auto` trên OWASP cho trung bình **46,38 giây**. Log FindSecBugs ghi plugin **1.14.0** và thời gian toàn lệnh Maven. OWASP ZAP 2.17.0 được thử ở quy mô pilot, có một ca xác minh thủ công. Số liệu ZAP hiện mô tả độ bao phủ cảnh báo, nên chưa có Precision, Recall hoặc F1 để so với hai công cụ SAST. [Log Semgrep](../results/semgrep_repeatability.md) · [Log FindSecBugs](../results/findsecbugs_run.log) · [Độ bao phủ của ZAP](../results/zap_alert_coverage.md) · [Rà soát ZAP](../results/zap_manual_validation.md)

**Phần học máy là thử nghiệm mở rộng.** Đề tài dùng OWASP đã chuẩn hóa và MegaVul-Java để so sánh các mô hình. Ngưỡng được chọn trên Validation rồi áp dụng trên Test. OWASP-Masked chỉ dùng để quan sát ảnh hưởng của việc che chuỗi hằng, vì sau khi che có chuỗi token trùng giữa Test và các tập còn lại. [Danh mục và cách chia dữ liệu](dataset_manifest.md) · [Kết quả OWASP](../results/final/results_owasp.csv) · [Kết quả MegaVul-Java](../results/final/results_megavul.csv)
