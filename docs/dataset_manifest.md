# Danh mục dữ liệu DT065

OWASP Benchmark là bộ dữ liệu chính để so sánh công cụ. Phần học máy dùng OWASP đã chuẩn hóa và MegaVul-Java. Juliet Java là dữ liệu thử nghiệm bổ sung.

## 1. OWASP Benchmark Java 1.2

- Đề tài dùng commit `8b67a88d73b2594570fc21150705283de884620b`, tải ngày 12/10/2026. Kho ghi giấy phép GPL v2 trong tệp `BenchmarkJava/LICENSE`. [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava)
- Bảng so sánh công cụ dùng cả **2.740 ca** (1.415 có lỗi, 1.325 an toàn, 11 nhóm CWE). Phần học máy loại 4 ca trùng theo chuỗi token chuẩn hóa và còn **2.736 ca** (1.415 có lỗi, 1.321 an toàn).
- Mỗi lần chia có 1.915 ca huấn luyện, 410 ca xác thực và 411 ca kiểm thử. Cả 5 lần chia đều được kiểm tra theo `std_key`, khóa tạo từ chuỗi token chuẩn hóa trước khi che chuỗi. Kết quả là 0 khóa trùng giữa các tập.
- Trong **thử nghiệm OWASP-Masked**, sau khi thay chuỗi hằng bằng `STR`, 2.736 ca còn 2.726 chuỗi token khác nhau và 9 nhóm trùng chuỗi có nhãn mâu thuẫn. Số ca Test có chuỗi trùng với Train hoặc Validation ở 5 lần chia lần lượt là **4, 2, 4, 4, 3**. Kết quả Masked được xem là thử nghiệm sơ bộ. Muốn dùng kết quả để so sánh chính thức cần kiểm tra trùng và nhãn trên chuỗi sau khi che, chia lại dữ liệu rồi chạy lại thí nghiệm. [Dữ liệu OWASP đã xử lý](../data/processed/owasp_clean.parquet) · [Kiểm thử theo std_key](../tests/test_pipeline.py)

## 2. MegaVul-Java

- Bài báo MSR 2024 mô tả bộ MegaVul cho C/C++. Kho dự án có bản mở rộng Java và ghi giấy phép GPL-3.0. Tệp Parquet dùng trong DT065 lấy từ bản do tài khoản `athrv` đăng trên Hugging Face, tải ngày 05/12/2026. [Bài báo MSR 2024](https://doi.org/10.1145/3643991.3644886) · [Kho MegaVul](https://github.com/Icyrockton/MegaVul#megavul-statistics) · [Giấy phép MegaVul](https://github.com/Icyrockton/MegaVul/blob/main/LICENSE) · [Bản Java dạng Parquet](https://huggingface.co/datasets/athrv/megavul-vulnerability-detection-java)
- Bản tải về có 41.949 hàm Java (2.433 có nhãn lỗi, 39.516 có nhãn an toàn), 362 kho và 775 mã CVE. Có 1.342 bản ghi trùng chính xác và 11 nhóm nhãn mâu thuẫn. Ba cặp Train–Validation, Train–Test và Validation–Test lần lượt có 156, 203 và 60 hàm trùng. Trong 313 kho có mặt ở Test, 312 kho cũng có mặt ở Train.
- Sau chuẩn hóa, loại 633 dòng thuộc 29 nhóm xung đột nhãn và 3.492 dòng dư thuộc 1.418 nhóm trùng. Còn **37.824 hàm**, với 2.265 mẫu có nhãn lỗi (khoảng 6%), 362 kho và 774 mã CVE.
- Ở cả 5 lần chia, các mẫu cùng `repo_name` nằm trong cùng một tập. Lần chia đầu có 230 kho ở Train, 70 ở Validation và 62 ở Test. Kiểm tra theo `std_key` và `repo_name` cho kết quả 0 khóa và 0 kho trùng giữa các tập. Lần chia này giữ phân bố nhãn tự nhiên, với ít mẫu có nhãn lỗi hơn mẫu có nhãn an toàn. [Thống kê chia dữ liệu](../results/final/data_audit_report.json)

## 3. Juliet Java 1.3

- Đề tài lấy dữ liệu thử nghiệm bổ sung từ NIST SARD, tải ngày 05/12/2026. Trang NIST ghi giấy phép CC0 1.0. Bảng 2 của Liang ghi nhận SARD là một nguồn được dùng trong một số nghiên cứu. [Juliet Java 1.3](https://samate.nist.gov/SARD/test-suites/111)
- Đề tài lấy các biến thể tự chứa thuộc 10 nhóm CWE tương ứng với OWASP. Quá trình xử lý bỏ chú thích và ẩn tên hàm `bad` / `good*` cùng tên lớp `CWE*` để hạn chế việc mô hình đoán nhãn từ tên và chú thích. Sau loại trùng, còn **4.751 hàm** từ 8.227 hàm trích xuất ban đầu, với 2.375 mẫu có lỗi và 2.376 mẫu an toàn.
- Các mẫu thuộc cùng họ `base_template` được giữ trong một tập. Lần chia đầu có 101 họ ở Train, 22 ở Validation và 21 ở Test. Cả 5 lần chia đều có 0 khóa `std_key` và 0 họ `base_template` trùng giữa các tập. [Thống kê chia dữ liệu](../results/final/data_audit_report.json)

## 4. Mã kiểm tra toàn vẹn SHA-256

| Tệp dữ liệu | Kích thước (byte) | SHA-256 |
| --- | ---: | --- |
| `data/expectedresults-1.2.csv` | 98.069 | `f0311c850dea7f15125113f7cfdbd7ad612d7f5951c7331584f6981b6ae2d630` |
| `downloads/juliet-java-1.3.zip` | 76.798.417 | `d985f4177c2bcd7b03455a05c1c8f2e755f55c9eb250accd052f05f877347e60` |
| `data/megavul_java/train-00000-of-00001.parquet` | 12.060.617 | `3ca0dc6da75ea7569ccdaef8b37504a1b6175389f648c083afe562bba4d03194` |
| `data/megavul_java/validation-00000-of-00001.parquet` | 1.697.324 | `4a7651e4f5643280406f3539e0e0b5162d05bba1d8c640fe8b3676ddf2fdffeb` |
| `data/megavul_java/test-00000-of-00001.parquet` | 2.571.062 | `ad84e6b2cab3dfccbba966ee188a8ad23c320e5ebd5ba3f22fefdd53d0172c0e` |
| `data/processed/owasp_clean.parquet` | 3.254.324 | `db5c1c433cfc835260346f01857af47232ddb39d0deb424eaf9ec3297999e63d` |
| `data/processed/megavul_java_clean.parquet` (đã gồm Semgrep) | 35.473.066 | `5da037cb5b7ca37a16f0d70e943d3115a09d3fc920578a25bf1816175797534e` |
| `data/processed/juliet_java_clean.parquet` (đã gồm Semgrep) | 4.127.687 | `42e7457aa13e4513bdca789b4e809474fbf1b3c85eb3bbdda62a30d2c49bd693` |
