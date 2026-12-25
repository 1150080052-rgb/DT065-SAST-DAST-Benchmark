# Hình trong báo cáo

Tên tệp theo đúng số hình trong báo cáo Word.

| Hình | Nội dung | Tệp | Cách tạo |
| --- | --- | --- | --- |
| 3.1 | Quy trình thực nghiệm của đề tài | [hinh_3_1_quy_trinh.png](hinh_3_1_quy_trinh.png) | Sơ đồ vẽ trong Word |
| 3.2 | OWASP Benchmark sau làm sạch | [hinh_3_2_owasp.png](hinh_3_2_owasp.png) | `plot_report_figures.py` |
| 3.3 | MegaVul-Java: rò rỉ trước và sau khi xử lý, các nhóm lỗi chính | [hinh_3_3_megavul.png](hinh_3_3_megavul.png) | `plot_report_figures.py` |
| 3.4 | Kiến trúc mô hình CNN+SAST+W2V | [hinh_3_4_kien_truc.png](hinh_3_4_kien_truc.png) | Sơ đồ vẽ trong Word |
| 4.1 | Đường cong ROC, PR và ma trận nhầm lẫn trên OWASP-Masked, seed 0 | [hinh_4_1_roc_owasp_masked.png](hinh_4_1_roc_owasp_masked.png) | `plot_report_figures.py` |
| 4.2 | F1 trung bình của sáu phương pháp trên ba bộ dữ liệu | [hinh_4_2_f1_ba_bo_du_lieu.png](hinh_4_2_f1_ba_bo_du_lieu.png) | `plot_report_figures.py` |
| 4.3 | Đường cong ROC, PR và ma trận nhầm lẫn trên MegaVul-Java, seed 0 | [hinh_4_3_roc_megavul.png](hinh_4_3_roc_megavul.png) | `plot_report_figures.py` |
| 4.4 | Phân bố F1 qua 5 seed | [hinh_4_4_f1_5_seed.png](hinh_4_4_f1_5_seed.png) | `plot_report_figures.py` |
| 4.5 | F1 khi nhóm CWE bị giấu khỏi tập huấn luyện | [hinh_4_5_loco.png](hinh_4_5_loco.png) | `plot_report_figures.py` |
| 4.6 | Thay đổi xác suất khi che từng cụm token ở hai hàm xử lý XML | [hinh_4_6_che_thu_token.png](hinh_4_6_che_thu_token.png) | `plot_report_figures.py` |
| 4.7 | Đường hiệu chuẩn trước và sau trên MegaVul-Java, gộp 5 seed | [hinh_4_7_hieu_chuan.png](hinh_4_7_hieu_chuan.png) | `report_extra_tables.py` |

Vẽ lại chín hình từ số liệu đã lưu:

```powershell
.venv\Scripts\python.exe scripts\plot_report_figures.py
.venv\Scripts\python.exe scripts\report_extra_tables.py
```
