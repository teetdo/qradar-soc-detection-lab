# Bước 1 — IOC Extraction MVP

Mục tiêu: từ file QRadar xuất ra (CSV hoặc JSON), tìm các Indicator of
Compromise (IPv4, domain, MD5/SHA1/SHA256), loại bỏ cái sai và cái trùng, rồi
xuất `extracted_iocs.json` và `extracted_iocs.csv`. Chưa gọi API bên ngoài,
chưa làm dashboard.

## 1. Cài đặt

Bước này **chỉ dùng thư viện chuẩn của Python** (không cần `pip install`),
để bạn chạy được ngay trên Kali/Ubuntu/Windows.

```bash
python3 --version          # cần 3.8 trở lên
git clone https://github.com/teetdo/qradar-soc-detection-lab.git
cd qradar-soc-detection-lab
```

Trên Windows dùng `python` thay cho `python3`.

Vì sao chưa dùng Pandas/FastAPI như đặc tả? Bước 1 chỉ đọc vài trăm dòng, thư
viện chuẩn là đủ và dễ đọc hơn cho người mới. Pandas sẽ vào ở bước tương
quan/báo cáo, FastAPI/Streamlit ở bước 5.

| Thư viện chuẩn | Dùng để làm gì |
|---|---|
| `csv` | Đọc file CSV đúng chuẩn (payload có dấu phẩy, xuống dòng trong ngoặc kép) |
| `json` | Đọc export JSON, ghi `extracted_iocs.json` |
| `re` | Biểu thức chính quy: **tìm ứng viên** IOC trong payload |
| `ipaddress` | **Kiểm tra** IPv4 hợp lệ và phân loại private/public/loopback |
| `base64` | Giải mã cột payload base64 khi cột payload chữ bị trống |
| `hashlib` | Tính SHA256 file đầu vào để chứng minh không sửa bằng chứng |
| `dataclasses` | Khai báo `Event`, `Indicator` gọn gàng |
| `logging` | Ghi cảnh báo (dòng bị bỏ qua, file sai định dạng) |
| `argparse` | Tạo dòng lệnh `python -m ti_platform extract ...` |
| `unittest` | Viết và chạy kiểm thử |

## 2. Bước đầu tiên: xem cấu trúc thật của file QRadar

Trước khi viết code trích xuất, phải hiểu dữ liệu. Dùng công cụ có sẵn:

```bash
python3 tools/inspect_csv.py evidence/R4_login_sequence.csv.csv --columns
```

Phát hiện quan trọng:

1. File "Export to CSV" của QRadar CE 7.3.3 trong lab **không có dòng tiêu
   đề**, mỗi sự kiện có **76 cột**.
2. `R2_portscan` và `R3_recon_bruteforce` chỉ có 3 cột (IP, phút, số lượng)
   vì đó là kết quả AQL `GROUP BY` — **không có payload**, nên không trích
   IOC được. Chương trình báo lỗi rõ ràng thay vì im lặng.
3. Ý nghĩa cột được **suy luận** bằng cách so giá trị với payload đã giải mã
   (không có tài liệu IBM cho thứ tự cột này):

| Cột | Ý nghĩa (suy luận) | Ví dụ |
|---|---|---|
| 9 | Payload dạng base64 | `PDM4Pk9jdCAy...` |
| 19 | Payload dạng chữ (UTF-8) | `<38>Oct 28 07:33:15 labhost sshd[5254]: Failed password ...` |
| 20 | Event Name | `Unknown Generic Log Event` |
| 30 | Thời gian thiết bị (epoch ms) — khớp timestamp syslog trong payload | `1793172795000` |
| 39 | Start time (epoch ms) | `1793172784991` |
| 40 | Liên kết offense | `No Offense` |
| 42 | Log Source | `SIM Generic Log DSM-7 :: qradar` |
| 47 | Source IP | `192.168.10.20` |
| 66 | Destination IP | `192.168.10.20` |
| 56 | Payload dạng hex — **không quét** (tránh nhận nhầm chuỗi hex thành hash) |

4. Đúng như bài học ở PHẦN 4 mục 6 của hồ sơ: với log SSH, cột Source IP là
   `192.168.10.20` (IP nạn nhân, do DSM catch-all). IP kẻ tấn công thật
   `192.168.20.10` **chỉ nằm trong payload**. Vì vậy extractor quét cả
   payload lẫn cột IP, và ghi lại IOC được tìm thấy ở đâu (`found_in`).

Với JSON, chương trình nhận danh sách sự kiện hoặc dạng
`{"events": [...]}` của Ariel REST API. Câu AQL gợi ý để xuất JSON có đủ
trường:

```sql
SELECT starttime, devicetime, sourceip, destinationip, username,
       LOGSOURCENAME(logsourceid) AS logsource, QIDNAME(qid) AS eventname,
       UTF8(payload) AS payload
FROM events WHERE ... LAST 24 HOURS
```

## 3. Thiết kế logic trích xuất

```
file .csv/.json ──collectors──▶ [Event] ──extractors──▶ [Indicator] ──export──▶ JSON + CSV
```

- **Collector** (`collectors/qradar_export.py`): đọc file, kiểm tra
  (tồn tại, không rỗng, ≤ 50 MB, đúng đuôi, đúng số cột / JSON hợp lệ), đổi
  mỗi dòng thành một `Event` chuẩn hóa. Nội dung log chỉ được *đọc như chữ*,
  không bao giờ được thực thi.
- **Validator** (`extractors/validators.py`): theo nguyên tắc *regex tìm ứng
  viên, validator quyết định*:
  - `find_ipv4`: regex 4 nhóm số → `ipaddress.IPv4Address` kiểm tra (loại
    `999.1.1.1`, `010.0.0.1`, `0.0.0.0`) → gắn `scope`. Scope quan trọng cho
    bước 2: **không** tra IP private trên VirusTotal/AbuseIPDB.
  - `find_domains`: regex dạng `nhãn.nhãn.tld` → kiểm tra độ dài (RFC 1035)
    và TLD nằm trong danh sách cho phép. Dữ liệu thật của lab có nhiều chuỗi
    "giống domain" phải loại: `QRadar.auditMenuItemSelected`,
    `com.q1labs.core.types...`, `0.COUNT`, `8.0`, `1794194221.687`.
  - `find_hashes`: chuỗi hex đúng 32/40/64 ký tự → MD5/SHA1/SHA256; loại
    UUID, chuỗi toàn chữ số, chuỗi dính vào chữ khác.
- **Extractor** (`extractors/ioc_extractor.py`): gom theo khóa
  `(loại, giá trị)` để khử trùng; mỗi IOC giữ `occurrences`, `first_seen`,
  `last_seen`, `found_in` và danh sách `references` (file + số bản ghi +
  thời gian + log source) để truy ngược về bằng chứng gốc.
- **Export** (`extractors/export.py`): ghi JSON đầy đủ và CSV một dòng/IOC;
  ghi SHA256 của từng file đầu vào (khớp `evidence/evidence_hashes.sha256`).

## 4. Chạy

```bash
# Một file
python3 -m ti_platform extract evidence/R4_login_sequence.csv.csv

# Nhiều file, chọn thư mục ra, xem log chi tiết
python3 -m ti_platform extract evidence/R4_login_sequence.csv.csv evidence/R1_offense.csv.csv --out output -v

# Chỉ lấy IPv4
python3 -m ti_platform extract evidence/R4_login_sequence.csv.csv --types ipv4
```

Kết quả mong đợi với R4 + R1 (126 sự kiện):

```
126 events from 2 file(s) -> 6 unique IOCs {'ipv4': 6}
  ipv4    127.0.0.1 (loopback)  x31  ...
  ipv4    192.168.10.103 (private)  x35  ...
  ipv4    192.168.10.2 (private)  x22  ...
  ipv4    192.168.10.20 (private)  x220  2026-10-28T07:33:15.000Z -> 2026-11-09T04:05:16.000Z
  ipv4    192.168.10.254 (private)  x4  ...
  ipv4    192.168.20.10 (private)  x97  2026-10-28T07:33:15.000Z -> 2026-11-09T03:20:25.000Z
```

Không có domain hay hash: đúng với dữ liệu thật (log SSH/auditd/QRadar audit
không chứa domain hay hash). Bộ kiểm thử dùng các giá trị chuẩn công khai
(`example.com`, hash của chuỗi rỗng) để kiểm tra phần này.

File mẫu đã sinh sẵn: [sample-output/extracted_iocs.json](sample-output/extracted_iocs.json),
[sample-output/extracted_iocs.csv](sample-output/extracted_iocs.csv).

## 5. Kiểm thử

```bash
python3 -m unittest -v
```

Kết quả mong đợi: `OK` (19 test của Bước 1; sau Bước 2 tổng cộng là 34). Các test chính:

- `test_r4_expected_indicators`: R4 phải ra đúng 2 IP; IP kẻ tấn công
  `192.168.20.10` xuất hiện 87 lần, chỉ trong payload, từ 07:33:15 28/10 đến
  19:08:24 01/11 (khớp TC11/TC17 trong hồ sơ).
- `test_r1_expected_indicators_and_no_false_domains`: R1 ra đúng 6 IP, không
  domain giả.
- `test_json_and_csv_outputs_and_evidence_untouched`: SHA256 file bằng chứng
  trước/sau giống nhau và khớp manifest.

Bộ test JSON dùng `tests/fixtures/qradar_events_sample.json`, chuyển từ 3 dòng
thật của R4 sang dạng kết quả Ariel (không bịa dữ liệu).

## 6. Danh sách ảnh chụp nên thu thập

- [ ] Terminal: `python3 -m unittest -v` → OK
- [ ] Terminal: lệnh `extract` trên R4 + R1 và bảng IOC in ra
- [ ] `extracted_iocs.csv` mở trong Excel/LibreOffice
- [ ] Một IOC trong `extracted_iocs.json` với `references` trỏ về số bản ghi
- [ ] Đối chiếu: dòng tương ứng trong QRadar Log Activity (cùng thời gian, payload)

## 7. Hạn chế đã biết

- Thứ tự 76 cột CSV là **suy luận** từ dữ liệu lab (QRadar CE 7.3.3, cấu hình
  cột mặc định). Nếu đổi cột hiển thị trong Log Activity trước khi export,
  vị trí cột sẽ khác → sửa `CSV_COLUMNS`. Export JSON qua AQL ổn định hơn.
- Domain chỉ nhận TLD trong danh sách `KNOWN_TLDS`; domain dùng TLD khác sẽ bị
  bỏ sót (đánh đổi để tránh dương tính giả). Địa chỉ email chưa được tách.
- URL chưa được trích ở bước này (đặc tả liệt kê URL ở Phase 4; sẽ bổ sung khi
  có dữ liệu thật chứa URL).
- Chuỗi số dạng `a.b.c.d` hợp lệ (ví dụ số phiên bản `10.0.2.1`) sẽ bị coi là
  IP — cần người phân tích xem lại.
- `record_number` là số thứ tự bản ghi CSV, không phải số dòng văn bản (một
  payload có thể xuống dòng).
- IOC trong lab đều là IP private → ở bước 2 sẽ **không** được tra trên
  VirusTotal/AbuseIPDB và phải mang trạng thái `UNKNOWN`/`NOT_APPLICABLE`,
  không được coi là "sạch".
