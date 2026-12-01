# Hướng dẫn triển khai WMI Persistence Detector — TV4

## 1. Chuẩn bị Windows VM (OVA)

1. VirtualBox → File → Import Appliance → chọn OVA do TV1 bàn giao → Import. Nếu đã import thì dùng VM hiện có, không import lại.
2. Chụp snapshot trước khi kiểm thử; ưu tiên NAT khi cần cài dependency, không mở dịch vụ ra ngoài VM. Khởi động Windows và đăng nhập tài khoản lab được cấp quyền. Không chạy live scan trên máy cá nhân hoặc máy khác không được phép.
3. Chuyển ZIP source vào VM bằng shared folder/copy file. Giải nén tới `C:\NT230-TV4` sao cho thư mục này chứa `application`, `collector`, `detector`, `dataset`, `requirements.txt` (nếu có thư mục lồng nhau, cd vào đúng thư mục chứa requirements).
4. Mở PowerShell trong VM. Python 3.10–3.13 được khuyến nghị; kiểm tra `python --version` hoặc `py -3 --version`. Nếu chưa có, cài Python từ python.org theo quy định của nhóm. Không cần Streamlit, Node.js hay API key. Internet chỉ cần nếu tải Python/dependency.

## 2. Cài đặt

```powershell
cd C:\NT230-TV4
Get-ChildItem
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Dùng trực tiếp Python trong venv nên không cần thay đổi PowerShell Execution Policy. Nếu `python` chưa nằm trong PATH nhưng có Python launcher, thay `python -m venv .venv` bằng `py -3 -m venv .venv`. Nếu cài dependency lỗi do VM không có mạng, có thể tải wheel trên máy có Internet với `python -m pip download -r requirements.txt -d wheels` (cùng phiên bản Python/nền tảng phù hợp), copy thư mục wheels vào VM, rồi dùng `.\.venv\Scripts\python.exe -m pip install --no-index --find-links wheels -r requirements.txt`.

## 3. Chạy ứng dụng

```powershell
.\.venv\Scripts\python.exe -m application.app
```

Mở Edge/Chrome **bên trong VM**: `http://127.0.0.1:8501`. Nếu cổng đã bận: `.\.venv\Scripts\python.exe -m application.app --port 8502`, rồi mở http://127.0.0.1:8502. Dừng server bằng Ctrl+C. Không đóng PowerShell khi đang dùng. Không mở port hoặc tắt firewall. Localhost bên máy host khác localhost bên VM.

## 4. Demo offline (không cần VM có WMI hoạt động)

1. Tổng quan → Chạy demo với 2 mẫu synthetic. Mong đợi 2 subscriptions, 1 subscription có alert, 1 alert, không có dữ liệu thiếu.
2. Subscriptions → lọc Có cảnh báo → Xem. Kiểm tra Filter, Consumer, Binding, data_status, rule_results. Có thể lọc Thiếu dữ liệu và Ngoài phạm vi.
3. Alerts → chọn R03 → Xem. Kiểm tra severity và reason/evidence của Detector.
4. Offline Scan → chọn `dataset/benign/sample_s004.json` → Phân tích file. Mong đợi 1 subscription, 0 alert.
5. Chọn `dataset/suspicious/sample_s001.json` → Phân tích file. Mong đợi 1 subscription và 1 alert R03. Chỉ đọc file JSON, không chạy bất kỳ nội dung Consumer nào.
6. Chọn `dataset/suspicious/sample_s023.json` → Phân tích file. Mong đợi trạng thái PARTIAL; xem upstream issues và data coverage.
7. Thử file JSON sai cú pháp hoặc không đúng cấu trúc; UI phải báo lỗi, không hiển thị là một lần quét thành công. Kết quả lần quét thành công trước đó vẫn được giữ trong phiên.

Offline chấp nhận raw record, list, collector snapshot và normalized bundle. Nếu có eventlogs.json, chỉ upload kèm raw WMI. Với bundle đã chuẩn hóa, không upload event log thêm. Upload tối đa 16 MiB tổng request. Mỗi lần quét thành công tạo reports/scan-<id>/, có normalized.json, detection-report.json, alerts.csv và đầu vào WMI/log nếu có. Kết quả UI là lần quét mới nhất của tab; tải lại trang sẽ mất state, file đã lưu vẫn còn trên disk.

## 5. Live Scan Windows VM

1. Dừng app nếu đang chạy. Mở PowerShell trong VM với quyền phù hợp; nếu Security log bị Access denied và tài khoản lab được phép, dùng Run as administrator. Không cần cấp quyền trên máy host.
2. Chạy kiểm thử Collector thật:

```powershell
cd C:\NT230-TV4
$env:D12_RUN_LIVE_TESTS = '1'
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_collector.py -v
Remove-Item Env:D12_RUN_LIVE_TESTS
```

3. Khởi động lại app như mục 3. Live Scan → mặc định 24 giờ, 1000 events/nguồn; chọn các kênh cần đọc → Quét VM hiện tại. Root WMI namespace hiện là root/subscription. App chỉ thu thập read-only.
4. Xem Dashboard, Subscription, Alerts, collection_metadata, upstream issues. Khi thiếu Sysmon/Security quyền đọc hoặc nguồn log chưa bật, có thể nhận `partial`; ghi nhận đúng hạn chế, không tự xóa log hoặc thay đổi cấu hình bảo mật.
5. Reports → tải normalized.json, detection-report.json, eventlogs.json, alerts.csv; lưu ảnh màn hình kèm ngày/giờ, trạng thái nguồn, tên VM. Không mặc định 0 Alert là 0 persistence.

Nếu cần nghiệm thu với dataset lab thật, đề nghị TV1/TV2 cung cấp snapshot/evidence của các kịch bản đã được nhóm xác minh trong OVA. TV4 không tự tạo/kích hoạt PoC trong ứng dụng. Application Event Log của P03 chưa có trong Collector gốc, cần TV2 hỗ trợ nếu muốn thu evidence tự động. Các rule TV3 cũng chưa phát hiện mọi loại Consumer; không sửa kết luận để khớp PoC.

## 6. Evaluation

1. Evaluation → chọn `evaluation` → Chạy evaluation. Tập synthetic hiện có 8 mẫu (4 benign, 4 suspicious). Kết quả baseline của source đã kiểm tra: TP=4, TN=4, FP=0, FN=0; Precision=100%, Recall=100%, F1=100%, FPR=0%.
2. Kiểm tra Confusion matrix, metrics theo rule (N/A nếu mẫu số bằng 0), Coverage, dự đoán từng mẫu. Mẫu incomplete vẫn được tính theo chính sách TV3, coverage báo riêng.
3. Chọn `development` để chạy 16 mẫu phát triển. Không gộp kết quả vào tập evaluation khi báo cáo khả năng tổng quát hóa.
4. Reports → tải evaluation.json / evaluation.csv. Kết quả được lưu tự động trong reports/.

### Dataset VM mới khi TV2 bàn giao

Giữ tập synthetic nguyên vẹn. Tạo thư mục riêng `dataset_vm` với `labels.json` và các file JSON có một subscription/mẫu, ID trùng key manifest. Sao chép cấu trúc nhãn từ dataset/labels.json; tối thiểu `label` (benign/suspicious theo policy đã thống nhất), `file` (đường dẫn tương đối trong dataset), `expected_rule_ids` (mảng các rule đúng theo ground truth, có thể rỗng), `split` (ví dụ `vm_evaluation`), `source`, `vm_verified`. Chỉ đánh dấu vm_verified=true khi nhóm có bằng chứng. Giữ evidence, ID kịch bản, người xác minh cùng dataset theo quy trình nhóm. Không nhãn dựa trên dự đoán của Detector.

```powershell
.\.venv\Scripts\python.exe -m application.cli evaluate --dataset dataset_vm --split vm_evaluation
```

UI đọc manifest trong `dataset/labels.json`; nếu cần xem VM split trên UI, TV2 có thể bổ sung file/nhãn tương ứng vào dataset/ (không ghi đè synthetic và dùng split riêng). CLI hỗ trợ thư mục riêng để giữ dataset độc lập. Cần kiểm tra ground truth và số lượng tối thiểu 3 benign + 3 PoC theo Word; app không tự chứng nhận metadata.

## 7. CLI (không cần mở web)

```powershell
.\.venv\Scripts\python.exe -m application.cli offline dataset\benign\sample_s004.json
.\.venv\Scripts\python.exe -m application.cli offline dataset\suspicious\sample_s001.json
.\.venv\Scripts\python.exe -m application.cli live --hours 24 --max-events 1000
.\.venv\Scripts\python.exe -m application.cli evaluate --split evaluation
$LASTEXITCODE
```

Mã scan 0 = report hợp lệ không partial (có alert vẫn 0); 2 = report partial vẫn được lưu; 1 = lỗi. Evaluation 0 = chạy xong, 1 = lỗi, không có ngưỡng pass/fail tự động. Có thể cung cấp `--eventlogs path.json` cho raw input offline. `reports/` có đường dẫn được in ra.

## 8. Nghiệm thu và chụp ảnh báo cáo

| Task | Ảnh/evidence nên lưu |
|---|---|
| 1 | docs/tv4_design.md, sơ đồ luồng dữ liệu |
| 2–3 | Dashboard, sidebar, app khởi động |
| 4 | Offline scan + Live scan VM, normalized.json + detection-report.json |
| 5 | Alert evidence, Subscription detail, partial warning |
| 6 | Test Runner, kết quả theo sample |
| 7 | Confusion matrix và 4 metrics, provenance/coverage |
| 8 | JSON/CSV, kết quả unittest, ảnh UI thật, bảng lỗi còn lại |

Chụp ảnh của chính VM, không sử dụng kết quả synthetic như chứng cứ chạy PoC. Ghi rõ hai live test nếu skip, vì sao skip, tình trạng các log. Đối chiếu Word và nghiệm thu sau khi có dataset VM.

## 9. Xử lý lỗi thường gặp

- ModuleNotFoundError: chạy `-m application.app` ở root chứa requirements.txt, dùng đúng .venv, cài dependencies lại nếu cần.
- Không mở được localhost: đảm bảo browser chạy trong VM, server còn hoạt động, đúng cổng. Đừng mở port ra LAN.
- Access denied / WMI query failed: kiểm tra quyền tài khoản lab và Collector test; không coi lỗi là kết quả sạch.
- Schema validation failed: kiểm tra loại JSON đầu vào (không upload labels.json hoặc detection-report.json như WMI input); dùng sample hoặc raw snapshot đúng format.
- PARTIAL: xem upstream.issues, data_status, unavailable_fields và unanalysed_forms; vẫn giữ report để phân tích.
- Không có Sysmon: nguồn log có thể lỗi/partial. Giữ bằng chứng nguồn thiếu hoặc chỉ chọn nguồn có sẵn, ghi rõ phạm vi quét.
- Không có alert ở PoC vô hại: rules TV3 chỉ bao phủ R01–R04; thông báo TV3 để thống nhất phạm vi, không tự gán nhãn sai.
- UI không tải: thử Edge/Chrome mới trong VM; nếu môi trường hạn chế browser, sử dụng CLI để thu report và chẩn đoán.


