# DT065: Benchmark SAST/DAST trên OWASP Benchmark

Báo cáo cuối kỳ học phần An toàn và Bảo mật Hệ thống Thông tin, năm 2026.

| | |
| --- | --- |
| Sinh viên | Trần Trung Hiếu |
| MSSV | 1150080052 |
| Lớp | 11_ĐH_CNPM1 |
| Giảng viên hướng dẫn | ThS. Phạm Trọng Huynh |
| Trường | Đại học Tài nguyên và Môi trường TP.HCM, Khoa Công nghệ Thông tin |

## 1. Giới thiệu

Đề tài đo khả năng phát hiện và mức báo nhầm của Semgrep và FindSecBugs trên OWASP Benchmark Java 1.2. OWASP ZAP mới được chạy thử trên ứng dụng mẫu ở máy cục bộ, chưa có bảng điểm đầy đủ. Phần mở rộng cài lại năm mạng học sâu đọc chuỗi token (LSTM, BLSTM, GRU, BGRU, CNN) và một mô hình ghép CNN với đặc trưng tĩnh, rồi chấm trên OWASP Benchmark và MegaVul-Java.

Bài báo chính: Liang và cộng sự, [A survey of source code vulnerability analysis based on deep learning](https://doi.org/10.1016/j.cose.2024.104098), Computers & Security, 2025. Đây là bài tổng quan nên đề tài đối chiếu ở mức nhận định, xem [phiếu đối chiếu](docs/paper_reproduction.md).

## 2. Cấu trúc thư mục

| Thư mục | Nội dung |
| --- | --- |
| [reports/](reports) | Báo cáo Word và slide. Bản cuối kỳ là [DT065_BaoCaoCuoiKy_45TrangDanhSo.docx](reports/DT065_BaoCaoCuoiKy_45TrangDanhSo.docx); `DT065_BaoCaoCuoiKy_7Phan.docx` là bản trước đó |
| [figures/](figures) | 11 hình trong báo cáo, đặt tên theo số hình |
| [tables/](tables) | 32 bảng trong báo cáo, mỗi bảng một tệp CSV |
| [scripts/](scripts) | Mã nguồn: chuẩn bị dữ liệu, huấn luyện, kiểm định, vẽ hình |
| [tests/](tests) | Kiểm thử tự động |
| [data/](data) | Nhãn OWASP, MegaVul-Java gốc và ba bộ dữ liệu đã xử lý |
| [results/](results) | Kết quả quét, điểm từng seed, checkpoint và xác suất dự đoán |
| [docs/](docs) | Nguồn dữ liệu, giấy phép, checksum, thiết kế nghiên cứu |

## 3. Cài đặt

Cần Windows 10/11 và **Python 3.10**. Không cần GPU. Tải mã nguồn về (git clone hoặc Download ZIP), mở PowerShell tại thư mục gốc rồi chạy:

```powershell
py -3.10 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 4. Chạy kiểm tra nhanh

Các lệnh này dùng dữ liệu và checkpoint có sẵn trong repository, không cần tải thêm.

```powershell
# Tính lại bảng điểm Semgrep và FindSecBugs từ CSV
.venv\Scripts\python.exe scripts\print_final_tables.py --tools-only

# Bốn phép kiểm thử: tách token, rò rỉ giữa các tập, khóa ngưỡng, chia tập sai
.venv\Scripts\python.exe tests\test_pipeline.py

# Nạp mô hình đã huấn luyện, dự đoán và giải thích hai hàm Java
.venv\Scripts\python.exe scripts\demo_predict.py

# Vẽ lại hình 3.2, 3.3 và 4.1 đến 4.6
.venv\Scripts\python.exe scripts\plot_report_figures.py

# Tính lại bảng 4.16 đến 4.21 và vẽ lại hình 4.7
.venv\Scripts\python.exe scripts\report_extra_tables.py
```

## 5. Chạy lại từ đầu

Các bước dưới đây ghi đè dữ liệu và kết quả đã lưu. Nên sao lưu `data/` và `results/` trước khi chạy.

**Bước 1. Tải mã nguồn OWASP Benchmark và Juliet Java.** Hai bộ này không nằm trong repository.

```powershell
git clone https://github.com/OWASP-Benchmark/BenchmarkJava.git
git -C BenchmarkJava checkout 8b67a88d73b2594570fc21150705283de884620b
New-Item -ItemType Directory -Force downloads
Invoke-WebRequest "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip" -OutFile downloads\juliet-java-1.3.zip
```

So mã SHA-256 của các tệp với [docs/dataset_manifest.md](docs/dataset_manifest.md) bằng lệnh `Get-FileHash`.

**Bước 2. Chuẩn bị dữ liệu:** làm sạch, khử trùng, chia tập theo 5 seed.

```powershell
.venv\Scripts\python.exe scripts\prepare_datasets.py
.venv\Scripts\python.exe scripts\run_semgrep_extra.py --dataset both
```

**Bước 3. Huấn luyện, kiểm định và phân tích.**

```powershell
.venv\Scripts\python.exe scripts\run_master_pipeline.py
.venv\Scripts\python.exe scripts\run_juliet_deshortcut.py
```

**Quét lại bằng công cụ SAST (tùy chọn).** Semgrep chạy với `--config auto`. Cấu hình này tải luật từ máy chủ nên số cảnh báo có thể đổi theo ngày, xem [ghi chú độ ổn định](results/semgrep_repeatability.md). FindSecBugs chạy bằng script có sẵn `BenchmarkJava/scripts/runFindSecBugs.bat`, cần JDK và Maven.

Hai kết quả quét lớn được nén để giảm dung lượng. Muốn chạy `rf_reproduce.py` hoặc `fsb_features_cv.py` thì giải nén trước:

```powershell
Expand-Archive results\zap_active_scan_alerts.zip -DestinationPath results
Expand-Archive results\findsecbugs_spotbugsXml.zip -DestinationPath BenchmarkJava\target
```

## 6. Kết quả chính

Trên 2.740 ca của OWASP Benchmark, một ca được tính là bị cảnh báo khi công cụ có ít nhất một phát hiện:

| Công cụ | TP | FP | FN | TN | Precision | Recall | F1 | Tỷ lệ báo nhầm |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Semgrep 1.180.0 | 1.273 | 560 | 142 | 765 | 69,45% | 89,96% | 0,7839 | 42,26% |
| FindSecBugs 1.14.0 | 1.410 | 1.189 | 5 | 136 | 54,25% | 99,65% | 0,7025 | 89,74% |

Khi yêu cầu Semgrep báo đúng mã CWE, F1 còn 0,7248. Thời gian quét trung bình của Semgrep là 46,38 giây qua ba lần chạy.

F1 trung bình qua 5 seed của các mô hình học:

| Dữ liệu | CNN | CNN + đặc trưng tĩnh + Word2Vec |
| --- | ---: | ---: |
| OWASP Benchmark | 0,9972 | 0,9991 |
| MegaVul-Java (mã dự án thật) | 0,3174 | 0,3358 |

Điểm gần tuyệt đối trên OWASP không giữ được trên mã thật. Trên MegaVul-Java, mô hình ghép hơn năm mạng của Liang về AUROC ở lần chia được kiểm định, nhưng chưa hơn một mạng MLP chỉ đọc đặc trưng tĩnh. Số liệu đầy đủ: [bảng trong báo cáo](tables/README.md), [kết quả OWASP](results/final/results_owasp.csv), [kết quả MegaVul-Java](results/final/results_megavul.csv), [kiểm định thống kê](results/final/stats_and_xai_summary.json).

## 7. Giới hạn

- OWASP ZAP mới ở mức chạy thử: chỉ có cảnh báo của luật thụ động, và mới chấm theo đúng mã CWE trên 67 ca securecookie (tìm được 23 trong 36 ca có lỗi, không báo nhầm ca nào). Đề tài chưa chạy CodeQL.
- OWASP-Masked còn 2 đến 4 ca Test trùng chuỗi với Train hoặc Validation ở mỗi lần chia, nên chỉ dùng để xem độ nhạy.
- Kiểm định Bootstrap và McNemar mới chạy trên seed 0.

## 8. Nguồn dữ liệu và giấy phép

| Dữ liệu | Nguồn | Giấy phép |
| --- | --- | --- |
| OWASP Benchmark Java 1.2 | [OWASP-Benchmark/BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) | GPL v2 |
| MegaVul-Java | [Icyrockton/MegaVul](https://github.com/Icyrockton/MegaVul), [bản Parquet](https://huggingface.co/datasets/athrv/megavul-vulnerability-detection-java) | GPL-3.0 |
| Juliet Java 1.3 | [NIST SARD](https://samate.nist.gov/SARD/test-suites/111) | CC0 1.0 |

Trong `results/`, tên người dùng máy tính ở log FindSecBugs đã được thay bằng `user`. Đề tài chỉ quét mã nguồn mở đã tải về và ứng dụng mẫu chạy ở máy cục bộ, không quét hệ thống bên ngoài nào. Repository không chứa mật khẩu, API key hay token.
