# SOC Threat Intelligence & IOC Investigation Platform

Phần mở rộng bằng Python của QRadar SOC Detection Lab: nhận sự kiện xuất từ
QRadar, trích xuất IOC, làm giàu bằng nguồn Threat Intelligence, tương quan,
chấm điểm rủi ro và sinh báo cáo điều tra. Đặc tả gốc: file XML
`PROJECT_SPECIFICATION` (SC-001).

Nguyên tắc: làm **một module một lần**, chỉ sang bước sau khi module hiện tại
đã qua kiểm thử; không bịa dữ liệu hay kết quả API.

## Lộ trình

| Bước | Nội dung | Ưu tiên | Trạng thái |
|---|---|---|---|
| 1 | IOC Extraction MVP: đọc CSV/JSON QRadar, trích IPv4 → domain → hash, kiểm tra hợp lệ, khử trùng, xuất JSON/CSV, unit test | P0 | ✅ Xong — xem [stage-1-ioc-extraction.md](stage-1-ioc-extraction.md) |
| 2 | Threat Intelligence Enrichment: VirusTotal, AbuseIPDB, lưu kết quả, xử lý lỗi API, trạng thái `UNKNOWN` | P0 | ✅ Xong (cần kiểm thử thật với API key) — xem [stage-2-enrichment.md](stage-2-enrichment.md) |
| 3 | Correlation & Risk Assessment: MISP, tương quan sự kiện, điểm rủi ro 0–100 (tách khỏi độ tin cậy), timeline | P1 | ⏳ Kế tiếp |
| 4 | Investigation Reporting: báo cáo JSON/CSV/HTML/Markdown, SHA256 bằng chứng | P1 | ○ |
| 5 | QRadar REST API + Streamlit dashboard | P2 | ○ |

## Cấu trúc mã

```
ti_platform/
├── models.py              # Event, Indicator: cấu trúc dữ liệu dùng chung
├── collectors/            # đọc export QRadar (CSV không header, JSON Ariel)
├── extractors/
│   ├── validators.py      # regex tìm ứng viên + kiểm tra hợp lệ
│   ├── ioc_extractor.py   # gom, khử trùng, first/last seen, tham chiếu event
│   └── export.py          # ghi extracted_iocs.json / .csv (+ SHA256 input)
├── enrichers/
│   ├── base.py            # Provider chung, trạng thái, rate limit, cache SQLite
│   ├── virustotal.py      # VirusTotal API v3
│   ├── abuseipdb.py       # AbuseIPDB API v2
│   └── enrich.py          # chạy qua inventory, ghi enriched_iocs.json
└── __main__.py            # dòng lệnh: python -m ti_platform extract|enrich ...
tests/                     # unittest trên dữ liệu bằng chứng thật
```

Các thư mục `correlation/`, `scoring/`, `reporting/`,
`dashboard/` sẽ được thêm ở các bước sau.
