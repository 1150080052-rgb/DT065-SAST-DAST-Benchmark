# Bảng trong báo cáo

Các bảng dưới đây được trích nguyên văn từ báo cáo Word, số bảng giữ đúng như trong báo cáo. Mỗi bảng có thêm một tệp CSV.

## Bảng 1.1. Các công trình liên quan

[bang_1_1_cac_cong_trinh_lien_quan.csv](bang_1_1_cac_cong_trinh_lien_quan.csv)

| Công trình | Cách làm và dữ liệu | Kết quả liên quan | Điểm còn thiếu so với mục tiêu đề tài |
| --- | --- | --- | --- |
| Mateo Tudela và cs, 2020 [17] | SAST, DAST, IAST trên 320 ca OWASP Benchmark | FindSecBugs: Recall 0,99, FPR 0,67, F1 0,74; ZAP: F1 0,45 | Chỉ lấy mẫu 320 ca, không có mô hình học |
| Li Z. và cs, 2022 (SySeVR) [15] | Cắt lát mã, Word2Vec, mạng hồi quy; C/C++ | BGRU: F1 92,6% | Dữ liệu phần lớn là mã tổng hợp |
| Chakraborty và cs, 2022 (ReVeal) [5] | Mạng đồ thị; mã Chromium và Debian | F1 41,25%; mô hình cũ giảm hơn 50% hiệu năng trên mã thật | Không xét Java, không so với SAST |
| Fu và Tantithamthavorn, 2022 (LineVul) [11] | Transformer; Big-Vul | F1 0,91 ở mức hàm | C/C++; Big-Vul còn nhiều nhãn sai và bản trùng [7] |
| Croft và cs, 2023 [7] | Đánh giá chất lượng bốn bộ dữ liệu lỗ hổng | 20–71% nhãn không chính xác, 17–99% bản ghi trùng | Không huấn luyện trên Java |
| Li K. và cs, 2023 [14] | Bảy công cụ SAST; OWASP và 165 CVE Java | Từng công cụ phát hiện tối đa 12,7%; gộp cả bảy vẫn sót 70,9% | Không có mô hình học |
| Bennett và cs, 2024 [1] | Bốn công cụ SAST, viết thêm luật Semgrep; 170 lỗ hổng | Từng công cụ 11,2–26,5%; gộp 38,8%; sau khi thêm luật 44,7% | Cải thiện dựa vào luật viết tay |
| Ding và cs, 2025 (PrimeVul) [8] | Mô hình ngôn ngữ cho mã; dữ liệu khử trùng | Mô hình 7B: F1 68,26% trên Big-Vul, 3,09% trên PrimeVul | C/C++; cần GPU |
| Liang và cs, 2025 [16] | Bài tổng quan về học sâu cho mã nguồn | Nêu hạn chế về dữ liệu, giải thích, khái quát, chi phí | Không chạy thực nghiệm riêng |

## Bảng 1.2. Năm hạn chế nêu trong bài báo gốc và phép thử của đề tài

[bang_1_2_nam_han_che_neu_trong_bai_bao_goc_va_phep_thu.csv](bang_1_2_nam_han_che_neu_trong_bai_bao_goc_va_phep_thu.csv)

| Mục trong bài | Nội dung hạn chế | Phép thử của đề tài |
| --- | --- | --- |
| 6.1.1 | Phụ thuộc lượng lớn dữ liệu có nhãn tốt; nhãn nhiễu và mất cân bằng làm giảm kết quả | Làm sạch MegaVul-Java, giữ tỷ lệ lỗi tự nhiên ở Test, so với OWASP |
| 6.1.2 | Khó giải thích vì sao mô hình đưa ra dự đoán | Che thử từng cụm token và đọc lại mã nguồn của ca được chọn |
| 6.1.3 | Khái quát kém sang ngôn ngữ hoặc loại lỗ hổng khác | Giấu từng nhóm CWE; huấn luyện trên OWASP rồi chấm trên Juliet |
| 6.1.4 | Phải đánh đổi giữa hiệu năng và chi phí tiền xử lý, tính toán | Đo số tham số, thời gian huấn luyện và thời gian suy luận trên CPU |
| 3.3 | Chuỗi token làm mất thông tin luồng điều khiển và luồng dữ liệu | Ghép thêm đặc trưng tĩnh và cảnh báo của Semgrep, rồi lược bỏ để đo phần đóng góp |

## Bảng 3.1. Các bộ dữ liệu đã xem xét

[bang_3_1_cac_bo_du_lieu_da_xem_xet.csv](bang_3_1_cac_bo_du_lieu_da_xem_xet.csv)

| Bộ dữ liệu | Ngôn ngữ | Quy mô | Nguồn nhãn | Vai trò trong đề tài |
| --- | --- | --- | --- | --- |
| OWASP Benchmark 1.2 | Java | 2.740 ca, 11 nhóm CWE | Người dựng bộ dữ liệu | Bộ chính |
| MegaVul, bản Java [19] | Java | 41.949 hàm, 362 kho, 775 CVE | Commit sửa CVE | Bộ chính |
| Juliet 1.3 [3] | C/C++, Java | 8.227 hàm Java trích được ở 10 nhóm CWE | Người dựng bộ dữ liệu | Thử bổ sung |
| Big-Vul [10] | C/C++ | 348 dự án, 3.754 CVE | Commit sửa CVE | Không dùng |
| CVEfixes [2] | Nhiều ngôn ngữ | 1.754 dự án, 5.365 CVE, 50.322 hàm | Commit sửa CVE | Không dùng |

## Bảng 3.2. Cách chia MegaVul-Java theo kho mã nguồn

[bang_3_2_cach_chia_megavul_java_theo_kho_ma_nguon.csv](bang_3_2_cach_chia_megavul_java_theo_kho_ma_nguon.csv)

| Seed | Train | Validation | Test | Hàm có lỗi ở Test | Tỷ lệ lỗi ở Test | Số kho (Train/Val/Test) |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 27.559 | 5.349 | 4.916 | 385 | 7,8% | 230 / 70 / 62 |
| 1 | 27.622 | 5.139 | 5.063 | 377 | 7,4% | 245 / 59 / 58 |
| 2 | 27.391 | 4.982 | 5.451 | 353 | 6,5% | 230 / 66 / 66 |
| 3 | 27.992 | 5.011 | 4.821 | 390 | 8,1% | 233 / 62 / 67 |
| 4 | 28.228 | 4.629 | 4.967 | 384 | 7,7% | 241 / 57 / 64 |

## Bảng 3.3. Các mô hình học và số tham số trung bình

[bang_3_3_cac_mo_hinh_hoc_va_so_tham_so_trung_binh.csv](bang_3_3_cac_mo_hinh_hoc_va_so_tham_so_trung_binh.csv)

| Mô hình | Cấu trúc | OWASP | MegaVul-Java |
| --- | --- | --- | --- |
| LogReg | Hồi quy logistic trên túi cụm 1–2 token | 3.045 | 29.960 |
| LSTM | Nhúng 64, một tầng 64 đơn vị, lấy cực đại theo thời gian | 97.998 | 766.606 |
| GRU | Như LSTM, thay ô nhớ bằng GRU | 89.678 | 758.286 |
| BLSTM | LSTM hai chiều, đầu ra 128 chiều | 131.342 | 799.950 |
| BGRU | GRU hai chiều, đầu ra 128 chiều | 114.702 | 783.310 |
| CNN | Nhúng 64, cửa sổ 3, 5 và 7, mỗi cỡ 64 bộ lọc | 126.478 | 795.086 |
| MLP tĩnh | 18 đặc trưng, một tầng ẩn 32 đơn vị | 705 | 705 |
| CNN+SAST | Ghép CNN và nhánh tĩnh, lớp nhúng học từ đầu | 141.550 | 810.158 |
| CNN+SAST+W2V | Như CNN+SAST, lớp nhúng khởi tạo bằng Word2Vec | 141.550 | 810.158 |

## Bảng 3.4. Mười tám đặc trưng của nhánh tĩnh

[bang_3_4_muoi_tam_dac_trung_cua_nhanh_tinh.csv](bang_3_4_muoi_tam_dac_trung_cua_nhanh_tinh.csv)

| Nhóm | Đặc trưng | Ví dụ từ khóa được đếm |
| --- | --- | --- |
| Cấu trúc (6) | Độ dài token, số dòng, số nhánh, số vòng lặp, số khối try/catch, độ sâu ngoặc | if, switch, for, while, catch |
| Cơ sở dữ liệu (2) | Truy vấn ghép chuỗi; truy vấn có tham số | executeQuery; prepareStatement |
| Hệ thống (2) | Gọi lệnh hệ điều hành; đọc ghi tệp | ProcessBuilder; FileInputStream |
| Mật mã (3) | Gọi hàm mật mã; thuật toán yếu; số ngẫu nhiên | Cipher; MD5, DES; Random |
| Web và XML (2) | Đọc ghi yêu cầu HTTP; LDAP, XPath, XML, giải tuần tự | getParameter; DocumentBuilder |
| Làm sạch (1) | Lời gọi bảo vệ | setSecure, escapeHtml, setFeature |
| Semgrep (2) | Có cảnh báo hay không; số cảnh báo | – |

## Bảng 3.5. Thiết lập huấn luyện dùng chung

[bang_3_5_thiet_lap_huan_luyen_dung_chung.csv](bang_3_5_thiet_lap_huan_luyen_dung_chung.csv)

| Thành phần | Giá trị |
| --- | --- |
| Bộ tối ưu | AdamW, tốc độ học 0,002, suy giảm trọng số 0,0001 |
| Số vòng | Tối đa 12; dừng khi AUPRC trên Validation không tăng sau 4 vòng; giữ trọng số tốt nhất |
| Kích thước lô | 64; riêng MegaVul-Java 128 |
| Cắt gradient, Dropout | Chuẩn tối đa 2,0; Dropout 0,2–0,3 tùy tầng |
| Độ dài chuỗi | 560 (OWASP), 256 (MegaVul-Java), 512 (Juliet) |
| Word2Vec | Skip-gram, 64 chiều, cửa sổ 5, bỏ token xuất hiện dưới 2 lần, 8 vòng, chỉ học trên Train |
| Seed | 42, 102, 202, 302, 402 (đánh số 0 đến 4 trong báo cáo) |

## Bảng 3.6. Các tệp chương trình chính

[bang_3_6_cac_tep_chuong_trinh_chinh.csv](bang_3_6_cac_tep_chuong_trinh_chinh.csv)

| Tệp trong scripts | Việc làm | Kết quả ghi ra |
| --- | --- | --- |
| prepare_datasets.py | Bỏ chú thích, đổi tên, khử trùng, chia tập theo 5 seed | Ba tệp Parquet trong data/processed |
| run_semgrep_extra.py | Bọc từng hàm MegaVul-Java và Juliet trong lớp giả rồi quét bằng Semgrep | Nhật ký JSON; cờ cảnh báo ghép vào tệp Parquet |
| run_fair_experiments.py | Tính 18 đặc trưng tĩnh, huấn luyện, khóa ngưỡng, chấm Test | Bảng điểm CSV, xác suất từng hàm (NPZ), mô hình (PT) |
| run_loco_ablation.py | Giấu lần lượt từng nhóm CWE của OWASP | owasp_loco_unseen_cwe.csv |
| run_juliet_deshortcut.py | Bỏ chữ ký hàm rồi chấm lại trên Juliet | Hai bảng điểm CSV |
| analyze_stats_xai.py | Bootstrap, McNemar, che thử token | stats_and_xai_summary.json |
| report_extra_tables.py | Phân tích ZAP, Recall theo nhóm lỗi, hiệu chuẩn xác suất | Bảng 4.16–4.21 và Hình 4.7 |

## Bảng 4.1. Cấu hình máy và phiên bản phần mềm

[bang_4_1_cau_hinh_may_va_phien_ban_phan_mem.csv](bang_4_1_cau_hinh_may_va_phien_ban_phan_mem.csv)

| Thành phần | Cấu hình hoặc phiên bản |
| --- | --- |
| Bộ xử lý, bộ nhớ | Intel Core i5-12500H, 16 GB RAM, không dùng GPU |
| Hệ điều hành | Windows 11 |
| Ngôn ngữ và thư viện | Python 3.10.11, PyTorch 2.14.1 (bản CPU), scikit-learn 1.7.2, gensim 4.4.0 |
| Công cụ quét | Semgrep 1.180.0, FindSecBugs 1.14.0, OWASP ZAP 2.17.0 |

## Bảng 4.2. Kết quả công cụ SAST trên 2.740 ca của OWASP Benchmark

[bang_4_2_ket_qua_cong_cu_sast_tren_2_740_ca_cua_owasp.csv](bang_4_2_ket_qua_cong_cu_sast_tren_2_740_ca_cua_owasp.csv)

| Công cụ và cách chấm | TP | FP | FN | TN | Precision | Recall | F1 | FPR | Điểm OWASP |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Semgrep, có ít nhất một cảnh báo | 1.273 | 560 | 142 | 765 | 69,45% | 89,96% | 0,7839 | 42,26% | 47,70 |
| Semgrep, cảnh báo đúng mã CWE | 1.118 | 552 | 297 | 773 | 66,95% | 79,01% | 0,7248 | 41,66% | 37,35 |
| FindSecBugs, có ít nhất một cảnh báo | 1.410 | 1.189 | 5 | 136 | 54,25% | 99,65% | 0,7025 | 89,74% | 9,91 |

## Bảng 4.3. Recall và FPR của hai công cụ SAST theo nhóm lỗi

[bang_4_3_recall_va_fpr_cua_hai_cong_cu_sast_theo_nhom.csv](bang_4_3_recall_va_fpr_cua_hai_cong_cu_sast_theo_nhom.csv)

| Nhóm lỗi | Ca có lỗi | Ca an toàn | Semgrep, Recall | Semgrep, FPR | FindSecBugs, Recall | FindSecBugs, FPR |
| --- | --- | --- | --- | --- | --- | --- |
| cmdi (CWE-78) | 126 | 125 | 0,929 | 0,872 | 1,000 | 0,888 |
| crypto (CWE-327) | 130 | 116 | 1,000 | 0,000 | 1,000 | 0,879 |
| hash (CWE-328) | 129 | 107 | 0,690 | 0,000 | 0,961 | 0,907 |
| ldapi (CWE-90) | 27 | 32 | 0,963 | 0,875 | 1,000 | 0,844 |
| pathtraver (CWE-22) | 133 | 135 | 0,902 | 0,785 | 1,000 | 0,956 |
| securecookie (CWE-614) | 36 | 31 | 1,000 | 0,000 | 1,000 | 1,000 |
| sqli (CWE-89) | 272 | 232 | 0,930 | 0,733 | 1,000 | 0,905 |
| trustbound (CWE-501) | 83 | 43 | 0,819 | 0,605 | 1,000 | 0,814 |
| weakrand (CWE-330) | 218 | 272 | 1,000 | 0,000 | 1,000 | 1,000 |
| xpathi (CWE-643) | 15 | 20 | 0,933 | 0,650 | 1,000 | 1,000 |
| xss (CWE-79) | 246 | 208 | 0,821 | 0,519 | 1,000 | 0,731 |

## Bảng 4.4. Đối chiếu thủ công sáu ca kiểm thử

[bang_4_4_doi_chieu_thu_cong_sau_ca_kiem_thu.csv](bang_4_4_doi_chieu_thu_cong_sau_ca_kiem_thu.csv)

| Ca | Cảnh báo | Nhãn | Nhận xét sau khi đọc mã |
| --- | --- | --- | --- |
| 00051 | Semgrep, chèn lệnh (CWE-78) | An toàn | Tham số vẫn được nối vào lệnh; chưa xác minh được khả năng khai thác |
| 00063 | Semgrep, đường dẫn tệp (CWE-22) | An toàn | Cảnh báo giả: (7 \* 18) + 106 > 200 luôn đúng, tên tệp là chuỗi cố định |
| 00064 | Semgrep, đường dẫn tệp (CWE-22) | An toàn | Cảnh báo giả: điều kiện hằng khiến tên tệp không đổi |
| 00090 | Semgrep, chèn lệnh (CWE-78) | An toàn | Cảnh báo giả: (7 \* 42) − 86 > 200 luôn đúng |
| 00097 | Semgrep, XSS (CWE-79) | An toàn | Ca thuộc nhóm CWE-501; dữ liệu đã được mã hóa HTML nên cảnh báo nhiều khả năng sai |
| 00736 | ZAP, cookie thiếu cờ Secure (CWE-614) | Có lỗi | Cảnh báo đúng: mã gọi cookie.setSecure(false) |

## Bảng 4.5. Kết quả trên OWASP Benchmark (trung bình 5 seed)

[bang_4_5_ket_qua_tren_owasp_benchmark_trung_binh_5_see.csv](bang_4_5_ket_qua_tren_owasp_benchmark_trung_binh_5_see.csv)

| Mô hình | AUROC | AUPRC | Accuracy | F1 (± độ lệch) | Prec. | Recall | FPR | Tham số | Huấn luyện (s) | Dự đoán (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 1,0000 | 1,0000 | 0,9990 | 0,9991 ± 0,0021 | 0,998 | 1,000 | 0,002 | 141.550 | 22,8 | 0,146 |
| CNN | 1,0000 | 1,0000 | 0,9971 | 0,9972 ± 0,0031 | 0,999 | 0,995 | 0,001 | 126.478 | 21,7 | 0,142 |
| CNN+SAST | 1,0000 | 1,0000 | 0,9946 | 0,9949 ± 0,0053 | 0,994 | 0,996 | 0,007 | 141.550 | 22,4 | 0,153 |
| BGRU | 0,9996 | 0,9996 | 0,9903 | 0,9906 ± 0,0097 | 0,992 | 0,990 | 0,009 | 114.702 | 184,5 | 0,554 |
| LogReg | 0,9992 | 0,9993 | 0,9854 | 0,9858 ± 0,0034 | 0,992 | 0,979 | 0,008 | 3.045 | 0,7 | 0,001 |
| BLSTM | 0,9986 | 0,9988 | 0,9844 | 0,9848 ± 0,0058 | 0,995 | 0,975 | 0,005 | 131.342 | 123,5 | 0,307 |
| GRU | 0,9970 | 0,9973 | 0,9800 | 0,9812 ± 0,0245 | 0,977 | 0,986 | 0,026 | 89.678 | 67,1 | 0,273 |
| LSTM | 0,9933 | 0,9941 | 0,9596 | 0,9604 ± 0,0153 | 0,969 | 0,954 | 0,034 | 97.998 | 29,3 | 0,136 |
| MLP tĩnh | 0,8512 | 0,8669 | 0,7470 | 0,7844 ± 0,0146 | 0,704 | 0,886 | 0,403 | 705 | 0,3 | < 0,001 |
| Semgrep | 0,7378 | 0,6782 | 0,7436 | 0,7835 ± 0,0130 | 0,697 | 0,895 | 0,419 | – | – | – |
| FindSecBugs | 0,5476 | 0,5432 | 0,5640 | 0,7033 ± 0,0052 | 0,543 | 0,997 | 0,902 | – | – | – |

## Bảng 4.6. F1 theo cách biểu diễn mã OWASP

[bang_4_6_f1_theo_cach_bieu_dien_ma_owasp.csv](bang_4_6_f1_theo_cach_bieu_dien_ma_owasp.csv)

| Mô hình | Giữ tên gốc | Chuẩn hóa tên biến | Che thêm chuỗi hằng |
| --- | --- | --- | --- |
| CNN+SAST | 1,0000 ± 0,0000 | 0,9949 ± 0,0053 | 0,9497 ± 0,0189 |
| CNN | 0,9992 ± 0,0014 | 0,9972 ± 0,0031 | 0,9094 ± 0,0180 |
| BGRU | 0,9984 ± 0,0027 | 0,9906 ± 0,0097 | 0,9025 ± 0,0225 |

## Bảng 4.7. Kết quả trên OWASP-Masked (trung bình 5 seed)

[bang_4_7_ket_qua_tren_owasp_masked_trung_binh_5_seed.csv](bang_4_7_ket_qua_tren_owasp_masked_trung_binh_5_seed.csv)

| Mô hình | AUROC | AUPRC | Accuracy | F1 (± độ lệch) | Prec. | Recall | FPR | Tham số | Huấn luyện (s) | Dự đoán (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 0,9956 | 0,9961 | 0,9620 | 0,9635 ± 0,0219 | 0,962 | 0,965 | 0,041 | 99.425 | 24,7 | 0,156 |
| CNN+SAST | 0,9929 | 0,9938 | 0,9470 | 0,9497 ± 0,0189 | 0,938 | 0,962 | 0,069 | 99.425 | 24,8 | 0,153 |
| CNN | 0,9736 | 0,9770 | 0,9085 | 0,9094 ± 0,0180 | 0,932 | 0,888 | 0,070 | 84.353 | 24,4 | 0,159 |
| BGRU | 0,9736 | 0,9767 | 0,8978 | 0,9025 ± 0,0225 | 0,893 | 0,915 | 0,120 | 72.577 | 265,2 | 0,729 |
| LogReg | 0,9396 | 0,9426 | 0,8672 | 0,8691 ± 0,0147 | 0,887 | 0,854 | 0,118 | 2.358 | 1,0 | 0,001 |
| MLP tĩnh | 0,8496 | 0,8651 | 0,7484 | 0,7864 ± 0,0143 | 0,703 | 0,893 | 0,407 | 705 | 0,6 | < 0,001 |
| Semgrep | 0,7378 | 0,6782 | 0,7436 | 0,7835 ± 0,0130 | 0,697 | 0,895 | 0,419 | – | – | – |

## Bảng 4.8. Kết quả trên MegaVul-Java (trung bình 5 seed)

[bang_4_8_ket_qua_tren_megavul_java_trung_binh_5_seed.csv](bang_4_8_ket_qua_tren_megavul_java_trung_binh_5_seed.csv)

| Mô hình | AUROC | AUPRC | Accuracy | F1 (± độ lệch) | Prec. | Recall | FPR | Tham số | Huấn luyện (s) | Dự đoán (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 0,7893 | 0,3382 | 0,8494 | 0,3358 ± 0,0254 | 0,255 | 0,504 | 0,123 | 810.158 | 32,3 | 0,830 |
| CNN+SAST | 0,7860 | 0,3341 | 0,8650 | 0,3336 ± 0,0275 | 0,275 | 0,450 | 0,101 | 810.158 | 33,3 | 0,868 |
| MLP tĩnh | 0,7848 | 0,3378 | 0,8562 | 0,3209 ± 0,0260 | 0,264 | 0,451 | 0,111 | 705 | 1,1 | 0,004 |
| BGRU | 0,7747 | 0,3141 | 0,8480 | 0,3128 ± 0,0384 | 0,239 | 0,467 | 0,121 | 783.310 | 258,8 | 3,536 |
| LSTM | 0,7725 | 0,3069 | 0,8480 | 0,3168 ± 0,0282 | 0,239 | 0,470 | 0,121 | 766.606 | 54,1 | 0,789 |
| BLSTM | 0,7703 | 0,3028 | 0,8564 | 0,3140 ± 0,0182 | 0,250 | 0,438 | 0,110 | 799.950 | 134,2 | 1,689 |
| CNN | 0,7678 | 0,3204 | 0,8621 | 0,3174 ± 0,0188 | 0,254 | 0,428 | 0,103 | 795.086 | 44,8 | 0,831 |
| GRU | 0,7618 | 0,2947 | 0,8394 | 0,3039 ± 0,0317 | 0,231 | 0,464 | 0,130 | 758.286 | 104,0 | 1,664 |
| LogReg | 0,7479 | 0,2826 | 0,8690 | 0,2964 ± 0,0340 | 0,274 | 0,379 | 0,091 | 29.960 | 2,7 | 0,002 |
| Semgrep | 0,5483 | 0,1488 | 0,9302 | 0,1722 ± 0,0968 | 0,717 | 0,099 | 0,002 | – | – | – |

## Bảng 4.9. Kết quả khi chỉ rà soát phần đầu danh sách, MegaVul-Java (trung bình 5 seed)

[bang_4_9_ket_qua_khi_chi_ra_soat_phan_dau_danh_sach_me.csv](bang_4_9_ket_qua_khi_chi_ra_soat_phan_dau_danh_sach_me.csv)

| Mô hình | Đúng, 1% | Tìm, 1% | Đúng, 5% | Tìm, 5% | Đúng, 10% | Tìm, 10% | Đúng, 20% | Tìm, 20% |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 72,6% | 9,8% | 42,8% | 28,6% | 30,1% | 40,2% | 22,0% | 58,6% |
| CNN+SAST | 76,6% | 10,3% | 40,3% | 27,0% | 29,9% | 40,0% | 21,5% | 57,4% |
| MLP tĩnh | 77,9% | 10,5% | 41,6% | 27,9% | 28,6% | 38,2% | 21,1% | 56,2% |
| CNN | 78,7% | 10,6% | 39,2% | 26,3% | 28,2% | 37,7% | 20,8% | 55,6% |
| BGRU | 72,7% | 9,8% | 38,1% | 25,5% | 28,5% | 38,0% | 20,7% | 55,1% |
| LogReg | 60,8% | 8,3% | 37,1% | 24,8% | 28,4% | 37,9% | 20,7% | 55,0% |

## Bảng 4.10. Paired Bootstrap của CNN+SAST+W2V trên MegaVul-Java, seed 0

[bang_4_10_paired_bootstrap_cua_cnn_sast_w2v_tren_megavu.csv](bang_4_10_paired_bootstrap_cua_cnn_sast_w2v_tren_megavu.csv)

| So với | ΔAUROC | p | ΔAUPRC | p | ΔF1 | p |
| --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST | +0,0116 | 0,086 | +0,0390 | 0,014 | +0,0003 | 1,000 |
| CNN | +0,0218 | < 0,005 | +0,0310 | 0,068 | +0,0115 | 1,000 |
| BGRU | +0,0269 | < 0,005 | +0,0391 | 0,020 | +0,0279 | 0,175 |
| BLSTM | +0,0299 | < 0,005 | +0,0337 | 0,093 | +0,0172 | 1,000 |
| GRU | +0,0378 | < 0,005 | +0,0336 | 0,093 | +0,0088 | 1,000 |
| LSTM | +0,0176 | 0,039 | +0,0463 | 0,018 | +0,0354 | 0,048 |
| MLP tĩnh | +0,0106 | 0,166 | +0,0024 | 0,878 | +0,0230 | 1,000 |
| LogReg | +0,0579 | < 0,005 | +0,0620 | 0,008 | +0,0399 | 0,204 |
| Semgrep | +0,2628 | < 0,005 | +0,2182 | < 0,005 | +0,2445 | < 0,005 |

## Bảng 4.11. Kiểm định McNemar tại ngưỡng đã khóa, MegaVul-Java, seed 0

[bang_4_11_kiem_dinh_mcnemar_tai_nguong_da_khoa_megavul.csv](bang_4_11_kiem_dinh_mcnemar_tai_nguong_da_khoa_megavul.csv)

| Phương pháp | Số cảnh báo | Cảnh báo đúng | Chỉ mô hình đề xuất đúng | Chỉ phương pháp này đúng | p |
| --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 654 | 175 | – | – | – |
| CNN+SAST | 364 | 126 | 76 | 268 | < 0,001 |
| CNN | 557 | 153 | 141 | 194 | 0,004 |
| BGRU | 756 | 176 | 253 | 153 | < 0,001 |
| BLSTM | 486 | 139 | 134 | 230 | < 0,001 |
| GRU | 482 | 142 | 167 | 273 | < 0,001 |
| LSTM | 777 | 175 | 277 | 154 | < 0,001 |
| MLP tĩnh | 310 | 109 | 105 | 317 | < 0,001 |
| LogReg | 391 | 115 | 198 | 341 | < 0,001 |
| Semgrep | 30 | 19 | 156 | 468 | < 0,001 |

## Bảng 4.12. Kết quả khi lược bỏ từng thành phần

[bang_4_12_ket_qua_khi_luoc_bo_tung_thanh_phan.csv](bang_4_12_ket_qua_khi_luoc_bo_tung_thanh_phan.csv)

| Cấu hình | F1 OWASP | F1 OWASP-Masked | AUPRC MegaVul-Java | F1 MegaVul-Java |
| --- | --- | --- | --- | --- |
| Đầy đủ | 0,9991 ± 0,0021 | 0,9635 ± 0,0219 | 0,3382 ± 0,0576 | 0,3358 ± 0,0254 |
| Bỏ Word2Vec | 0,9949 ± 0,0053 | 0,9497 ± 0,0189 | 0,3341 ± 0,0731 | 0,3336 ± 0,0275 |
| Bỏ nhánh tĩnh | 0,9972 ± 0,0031 | 0,9094 ± 0,0180 | 0,3204 ± 0,0480 | 0,3174 ± 0,0188 |
| Bỏ nhánh chuỗi | 0,7844 ± 0,0146 | 0,7864 ± 0,0143 | 0,3378 ± 0,0684 | 0,3209 ± 0,0260 |

## Bảng 4.13. Huấn luyện trên OWASP, chấm trên Juliet (seed 0)

[bang_4_13_huan_luyen_tren_owasp_cham_tren_juliet_seed_0.csv](bang_4_13_huan_luyen_tren_owasp_cham_tren_juliet_seed_0.csv)

| Mô hình | AUROC, có chữ ký | AUROC, bỏ chữ ký | F1, bỏ chữ ký | Recall, bỏ chữ ký | FPR, bỏ chữ ký |
| --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 0,696 | 0,695 | 0,653 | 0,675 | 0,391 |
| CNN+SAST | 0,637 | 0,641 | 0,595 | 0,687 | 0,620 |
| CNN | 0,620 | 0,617 | 0,616 | 0,803 | 0,804 |
| BGRU | 1,000 | 0,505 | 0,667 | 1,000 | 0,999 |
| BLSTM | 0,850 | 0,558 | 0,667 | 1,000 | 1,000 |
| GRU | 0,999 | 0,616 | 0,667 | 0,993 | 0,983 |
| LSTM | 1,000 | 0,518 | 0,329 | 0,252 | 0,280 |
| MLP tĩnh | 0,669 | 0,669 | 0,334 | 0,203 | 0,013 |
| Semgrep | 0,640 | 0,640 | 0,535 | 0,415 | 0,136 |

## Bảng 4.14. F1 theo độ dài hàm trên MegaVul-Java, seed 0

[bang_4_14_f1_theo_do_dai_ham_tren_megavul_java_seed_0.csv](bang_4_14_f1_theo_do_dai_ham_tren_megavul_java_seed_0.csv)

| Chỉ số | Đến 23 token | 24–45 token | 46–100 token | Trên 100 token |
| --- | --- | --- | --- | --- |
| Số hàm | 1.235 | 1.230 | 1.234 | 1.217 |
| Tỷ lệ hàm có lỗi | 2,1% | 3,3% | 8,8% | 17,3% |
| F1 của CNN+SAST+W2V | 0,061 | 0,222 | 0,231 | 0,397 |
| F1 của CNN+SAST | 0,000 | 0,218 | 0,202 | 0,417 |
| F1 của CNN | 0,000 | 0,210 | 0,226 | 0,380 |
| F1 của BGRU | 0,049 | 0,200 | 0,229 | 0,367 |
| F1 của LogReg | 0,000 | 0,103 | 0,200 | 0,370 |

## Bảng 4.15. Bốn trường hợp được giải thích bằng che thử

[bang_4_15_bon_truong_hop_duoc_giai_thich_bang_che_thu.csv](bang_4_15_bon_truong_hop_duoc_giai_thich_bang_che_thu.csv)

| Trường hợp | Mã mẫu, dự án | Xác suất | Token có \|ΔP\| lớn nhất |
| --- | --- | --- | --- |
| Đoán đúng có lỗi | MVJ_13548, WxJava (CWE-611) | 0,821 | “.” (0,0088), DocumentBuilderFactory (0,0079), “=” (0,0063) |
| Cảnh báo giả | MVJ_22382, CoreNLP (CWE-611) | 0,796 | “.” (0,0680), DocumentBuilderFactory (0,0558), “=” (0,0337) |
| Bỏ sót | MVJ_02682, stroom (CWE-611) | 0,126 | boolean (−0,0524), FUN1 (−0,0398), private (−0,0381) |
| Đoán đúng an toàn | MVJ_04105 (CWE-400) | 0,076 | “(” (−0,0150), for (−0,0127), “.” (−0,0119) |

## Bảng 4.16. Cảnh báo của OWASP ZAP theo loại

[bang_4_16_canh_bao_cua_owasp_zap_theo_loai.csv](bang_4_16_canh_bao_cua_owasp_zap_theo_loai.csv)

| Loại cảnh báo | Số cảnh báo | Số ca có lỗi | Số ca an toàn |
| --- | --- | --- | --- |
| CSP: script-src unsafe-inline | 5.492 | 1.415 | 1.325 |
| CSP: script-src unsafe-eval | 5.492 | 1.415 | 1.325 |
| Modern Web Application | 2.741 | 1.415 | 1.325 |
| Absence of Anti-CSRF Tokens | 2.184 | 1.105 | 1.079 |
| Information Disclosure - Sensitive Information in URL | 1.112 | 310 | 246 |
| Authentication Request Identified | 818 | 441 | 377 |
| Session Management Response Identified | 455 | 201 | 252 |
| User Controllable HTML Element Attribute (Potential XSS) | 368 | 190 | 178 |
| Timestamp Disclosure - Unix | 116 | 28 | 15 |
| Application Error Disclosure | 66 | 20 | 46 |
| Cookie Poisoning | 34 | 18 | 16 |
| Cookie Without Secure Flag | 23 | 23 | 0 |

## Bảng 4.17. OWASP ZAP trên 67 ca securecookie, chấm theo đúng mã CWE-614

[bang_4_17_owasp_zap_tren_67_ca_securecookie.csv](bang_4_17_owasp_zap_tren_67_ca_securecookie.csv)

| Nhãn của ca | Phản hồi của ứng dụng | Số ca | ZAP báo CWE-614 | ZAP không báo |
| --- | --- | --- | --- | --- |
| Có lỗi | Chạy bình thường | 23 | 23 | 0 |
| Có lỗi | Có trang lỗi | 13 | 0 | 13 |
| An toàn | Chạy bình thường | 22 | 0 | 22 |
| An toàn | Có trang lỗi | 9 | 0 | 9 |
| Tổng |  | 67 | 23 | 44 |

## Bảng 4.18. Recall theo nhóm lỗi trên MegaVul-Java, gộp 5 tập Test

[bang_4_18_recall_theo_nhom_loi_tren_megavul_java.csv](bang_4_18_recall_theo_nhom_loi_tren_megavul_java.csv)

| Nhóm lỗi | Lượt có lỗi | Hàm khác nhau | Số kho | Semgrep | MLP tĩnh | CNN | CNN+SAST+W2V | FPR, mô hình ghép |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Thực thể XML ngoài (XXE) (CWE-611) | 240 | 124 | 32 | 0,596 | 0,754 | 0,800 | 0,842 | 0,128 |
| Cross-site scripting (CWE-79) | 239 | 130 | 37 | 0,008 | 0,485 | 0,452 | 0,510 | 0,118 |
| Duyệt đường dẫn (CWE-22) | 213 | 138 | 39 | 0,033 | 0,587 | 0,516 | 0,592 | 0,277 |
| SQL injection (CWE-89) | 115 | 95 | 26 | 0,104 | 0,330 | 0,383 | 0,391 | 0,143 |
| Giải tuần tự hóa không an toàn (CWE-502) | 92 | 65 | 15 | 0,011 | 0,467 | 0,402 | 0,576 | 0,120 |
| Injection nói chung (CWE-74) | 85 | 38 | 8 | 0,024 | 0,153 | 0,129 | 0,153 | 0,043 |
| Kiểm tra đầu vào sai (CWE-20) | 58 | 40 | 12 | 0,017 | 0,483 | 0,414 | 0,569 | 0,034 |
| Lộ thông tin (CWE-200) | 57 | 30 | 9 | 0,000 | 0,123 | 0,246 | 0,263 | 0,069 |
| Lộ tài nguyên sai phạm vi (CWE-668) | 53 | 33 | 9 | 0,000 | 0,434 | 0,623 | 0,377 | 0,055 |
| Cạn kiệt tài nguyên (CWE-400) | 50 | 26 | 7 | 0,000 | 0,320 | 0,120 | 0,260 | 0,022 |
| Phân quyền sai (CWE-863) | 50 | 37 | 10 | 0,000 | 0,300 | 0,340 | 0,380 | 0,108 |

## Bảng 4.19. Hiệu chuẩn Platt trên MegaVul-Java (trung bình 5 seed)

[bang_4_19_hieu_chuan_platt_tren_megavul_java.csv](bang_4_19_hieu_chuan_platt_tren_megavul_java.csv)

| Mô hình | ECE trước | ECE sau | Brier trước | Brier sau | Xác suất TB trước | Xác suất TB sau |
| --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 0,128 ± 0,051 | 0,019 ± 0,005 | 0,093 ± 0,013 | 0,061 ± 0,005 | 20,3% | 7,8% |
| CNN+SAST | 0,120 ± 0,043 | 0,017 ± 0,004 | 0,091 ± 0,025 | 0,061 ± 0,006 | 19,4% | 7,7% |
| CNN | 0,134 ± 0,036 | 0,014 ± 0,004 | 0,100 ± 0,020 | 0,061 ± 0,005 | 20,9% | 7,8% |
| BGRU | 0,085 ± 0,030 | 0,013 ± 0,005 | 0,081 ± 0,011 | 0,061 ± 0,006 | 16,0% | 7,6% |
| MLP tĩnh | 0,100 ± 0,011 | 0,016 ± 0,004 | 0,074 ± 0,006 | 0,060 ± 0,006 | 17,4% | 8,1% |
| LogReg | 0,113 ± 0,013 | 0,016 ± 0,005 | 0,111 ± 0,008 | 0,062 ± 0,006 | 18,8% | 7,7% |

## Bảng 4.20. F1 của từng seed tại ngưỡng đã khóa, MegaVul-Java

[bang_4_20_f1_tung_seed_tren_megavul_java.csv](bang_4_20_f1_tung_seed_tren_megavul_java.csv)

| Mô hình | Seed 0 | Seed 1 | Seed 2 | Seed 3 | Seed 4 | Trung bình | Độ lệch chuẩn |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 0,3369 | 0,2927 | 0,3590 | 0,3462 | 0,3444 | 0,3358 | 0,0254 |
| CNN+SAST | 0,3364 | 0,2875 | 0,3532 | 0,3348 | 0,3561 | 0,3336 | 0,0275 |
| MLP tĩnh | 0,3137 | 0,2807 | 0,3333 | 0,3266 | 0,3501 | 0,3209 | 0,0260 |
| BGRU | 0,3085 | 0,2561 | 0,3067 | 0,3326 | 0,3602 | 0,3128 | 0,0384 |
| LSTM | 0,3012 | 0,2810 | 0,3116 | 0,3395 | 0,3504 | 0,3168 | 0,0282 |
| BLSTM | 0,3192 | 0,2964 | 0,2948 | 0,3224 | 0,3375 | 0,3140 | 0,0182 |
| CNN | 0,3248 | 0,2863 | 0,3231 | 0,3166 | 0,3364 | 0,3174 | 0,0188 |
| GRU | 0,3276 | 0,2676 | 0,2709 | 0,3242 | 0,3290 | 0,3039 | 0,0317 |
| LogReg | 0,2964 | 0,2435 | 0,2910 | 0,3321 | 0,3192 | 0,2964 | 0,0340 |
| Semgrep | 0,0916 | 0,0447 | 0,2482 | 0,2277 | 0,2489 | 0,1722 | 0,0968 |

## Bảng 4.21. AUROC của từng seed, MegaVul-Java

[bang_4_21_auroc_tung_seed_tren_megavul_java.csv](bang_4_21_auroc_tung_seed_tren_megavul_java.csv)

| Mô hình | Seed 0 | Seed 1 | Seed 2 | Seed 3 | Seed 4 | Trung bình | Độ lệch chuẩn |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CNN+SAST+W2V | 0,7864 | 0,7649 | 0,8024 | 0,7985 | 0,7943 | 0,7893 | 0,0149 |
| CNN+SAST | 0,7748 | 0,7649 | 0,8003 | 0,7923 | 0,7976 | 0,7860 | 0,0154 |
| MLP tĩnh | 0,7761 | 0,7693 | 0,8076 | 0,7631 | 0,8078 | 0,7848 | 0,0214 |
| BGRU | 0,7594 | 0,7395 | 0,7930 | 0,7894 | 0,7922 | 0,7747 | 0,0241 |
| LSTM | 0,7687 | 0,7289 | 0,7864 | 0,7903 | 0,7883 | 0,7725 | 0,0259 |
| BLSTM | 0,7562 | 0,7505 | 0,7810 | 0,7890 | 0,7748 | 0,7703 | 0,0164 |
| CNN | 0,7643 | 0,7503 | 0,7730 | 0,7730 | 0,7784 | 0,7678 | 0,0110 |
| GRU | 0,7485 | 0,7388 | 0,7632 | 0,7798 | 0,7787 | 0,7618 | 0,0182 |
| LogReg | 0,7285 | 0,7253 | 0,7673 | 0,7583 | 0,7600 | 0,7479 | 0,0195 |
| Semgrep | 0,5235 | 0,5101 | 0,5716 | 0,5646 | 0,5718 | 0,5483 | 0,0293 |

## Bảng 5.1. Nhận định của bài báo gốc và kết quả của đề tài

[bang_5_1_nhan_dinh_cua_bai_bao_goc_va_ket_qua_cua_de_t.csv](bang_5_1_nhan_dinh_cua_bai_bao_goc_va_ket_qua_cua_de_t.csv)

| Nhận định trong bài gốc | Kết quả đo được | Đánh giá |
| --- | --- | --- |
| Mạng hai chiều hơn mạng một chiều; BGRU nổi bật trong nhóm chuỗi token | F1 OWASP: BGRU 0,991, GRU 0,981; BLSTM 0,985, LSTM 0,960. F1 MegaVul-Java: LSTM 0,317, BGRU 0,313 | Đúng trên OWASP; không rõ trên mã thật |
| Word2Vec giúp biểu diễn token | F1 OWASP-Masked từ 0,950 lên 0,964; AUPRC MegaVul-Java seed 0 tăng 0,039 (p = 0,014) | Cùng chiều, mức tăng nhỏ |
| 6.1.1: phụ thuộc dữ liệu, nhiễu, mất cân bằng | F1 của mô hình đề xuất: 0,999 trên OWASP, 0,336 trên MegaVul-Java | Xác nhận |
| 6.1.2: khó giải thích | Che thử chỉ ra cụm API ở ca XXE và phát hiện một nhãn đáng ngờ | Giảm bớt, chưa giải quyết |
| 6.1.3: khái quát kém | CNN trượt nhóm hash; AUROC từ OWASP sang Juliet còn khoảng 0,5 với LSTM và BGRU | Xác nhận; ghép SAST giúp một phần |
| 6.1.4: chi phí tính toán | Thời gian huấn luyện trên MegaVul-Java: CNN+SAST+W2V 32,3 giây, BGRU 258,8 giây | Có phương án rẻ hơn trên CPU |
| 3.3: chuỗi token mất thông tin cấu trúc | Cảnh báo giả ở hàm đã vá; mô hình bỏ qua lệnh bảo vệ | Xác nhận; 18 đặc trưng chưa bù đủ |

## Bảng 5.2. Các phát hiện chính, bằng chứng và mức tin cậy

[bang_5_2_cac_phat_hien_chinh_va_muc_tin_cay.csv](bang_5_2_cac_phat_hien_chinh_va_muc_tin_cay.csv)

| Phát hiện | Bằng chứng | Mức tin cậy |
| --- | --- | --- |
| Điểm cao trên OWASP không chuyển sang mã dự án thật | F1 của các mạng học sâu từ 0,960–0,999 còn 0,304–0,336; Recall của Semgrep từ 0,90 còn 0,10 | Cao |
| Mạng đọc token dựa một phần vào chuỗi hằng | Che chuỗi làm F1 của CNN và BGRU giảm 0,088 so với bản đã đổi tên | Cao |
| Xác suất gốc cao hơn tần suất lỗi thật, sửa được bằng hiệu chuẩn | ECE từ 0,128 còn 0,019; giảm ở cả sáu mô hình, trên 5 seed | Cao ở vùng xác suất thấp |
| Mô hình ghép xếp hạng tốt hơn năm mạng của Liang | AUROC cao hơn cả năm mạng ở cả 5 seed; Bootstrap mới chạy trên seed 0 | Vừa, kiểm định mới một seed |
| Ghép cảnh báo SAST giúp ở nhóm lỗi chưa học | LOCO: F1 trung bình 0,843 so với 0,766 của CNN; không thắng ở từng nhóm | Vừa, mới một lần chia |
| Juliet để lộ nhãn qua chữ ký hàm | Bỏ chữ ký, AUROC của LSTM và BGRU từ 1,000 còn 0,518 và 0,505 | Vừa, mới một seed |
| ZAP bỏ sót khi yêu cầu gửi đi làm ứng dụng lỗi | 13 ca CWE-614 bị sót đều trả mã 500; 23 ca chạy bình thường đều được tìm thấy | Vừa, mới một nhóm lỗi |
| Mô hình chú ý đến lời gọi API nhạy cảm | Che thử ở ca XXE đoán đúng chỉ làm xác suất giảm tối đa 0,0088 | Thấp |

## Bảng 6.1. Phạm vi sử dụng của từng bộ dữ liệu

[bang_6_1_pham_vi_su_dung_cua_tung_bo_du_lieu.csv](bang_6_1_pham_vi_su_dung_cua_tung_bo_du_lieu.csv)

| Bộ dữ liệu | Dùng để trả lời | Không nên dùng để |
| --- | --- | --- |
| OWASP Benchmark | Công cụ SAST và mạng học sâu khác nhau thế nào trên một chuẩn có nhãn rõ; mạng phụ thuộc bao nhiêu vào chuỗi hằng | Kết luận về mã dự án thật; phân biệt các mạng sâu, vì hồi quy logistic đã đạt F1 0,9858 |
| OWASP-Masked | Mô hình còn lại gì khi lối tắt chuỗi hằng bị chặn | Xếp hạng chính thức, vì mỗi seed còn 2–4 ca Test trùng chuỗi với Train hoặc Validation |
| MegaVul-Java | Mô hình có khái quát được sang dự án chưa gặp không; nên đọc hàm nào trước | Ước lượng khả năng tuyệt đối, vì nhãn lấy từ commit và chưa được rà tay |
| Juliet Java | Mô hình có bám vào dấu hiệu tắt như chữ ký hàm không | Ước lượng hiệu năng thực tế, vì F1 gần 1 đến phần lớn từ dấu hiệu tắt |
