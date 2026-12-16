# Bước 2 — Làm giàu Threat Intelligence (VirusTotal, AbuseIPDB)

Mục tiêu: lấy `extracted_iocs.json` từ Bước 1, hỏi VirusTotal và AbuseIPDB về
từng IOC **công khai**, lưu câu trả lời kèm tên nguồn và thời điểm tra, rồi
xuất `enriched_iocs.json`. Nếu không có dữ liệu thì ghi rõ là không có, không
bao giờ tự kết luận "sạch".

Thông tin API đã kiểm tra trên tài liệu chính thức ngày 16/12/2026:

| Nguồn | Endpoint | Header | Giới hạn gói miễn phí |
|---|---|---|---|
| [VirusTotal v3](https://docs.virustotal.com/reference/public-vs-premium-api) | `GET /api/v3/ip_addresses/{ip}`, `/domains/{domain}`, `/files/{hash}` | `x-apikey` | 4 request/phút, 500/ngày, không dùng cho mục đích thương mại |
| [AbuseIPDB v2](https://docs.abuseipdb.com/) | `GET /api/v2/check?ipAddress=...&maxAgeInDays=90` | `Key`, `Accept: application/json` | 1.000 check/ngày (gói Standard), vượt thì trả HTTP 429 |

## 1. Tạo API key và cấu hình (không bao giờ ghi key vào code)

1. **VirusTotal:** đăng ký tài khoản tại virustotal.com, mở menu hồ sơ góc phải
   và chọn **API key**.
2. **AbuseIPDB:** đăng ký tại abuseipdb.com, vào **Account → API**, bấm
   **Create Key**.
3. Trong thư mục repo, sao chép file mẫu và điền key:

   ```bash
   cp .env.example .env      # Windows: copy .env.example .env
   nano .env                 # điền VT_API_KEY=... và ABUSEIPDB_API_KEY=...
   ```

   File `.env` đã nằm trong `.gitignore`, nên key không bao giờ bị đẩy lên
   GitHub. Có thể dùng biến môi trường thay cho file:
   `export VT_API_KEY=...` (Linux) hoặc `$env:VT_API_KEY="..."` (PowerShell).
   Nếu đã có biến môi trường thì giá trị trong `.env` không ghi đè lên nó.

Không cần cài thêm thư viện: HTTP dùng `urllib.request`, bộ nhớ đệm dùng
`sqlite3`, cả hai đều có sẵn trong Python.

## 2. Chạy

```bash
# 1) Trích IOC (Bước 1)
python3 -m ti_platform extract evidence/R4_login_sequence.csv.csv evidence/R1_offense.csv.csv

# 2) Làm giàu toàn bộ inventory
python3 -m ti_platform enrich output/extracted_iocs.json

# Tra nhanh một vài IOC công khai để kiểm thử (tiêu chí nghiệm thu Bước 2)
python3 -m ti_platform enrich --ioc 8.8.8.8 --ioc example.com -v

# Giới hạn số request để giữ quota, chỉ dùng 1 nguồn
python3 -m ti_platform enrich output/extracted_iocs.json --max-requests 4 --providers abuseipdb
```

**Kết quả mong đợi với dữ liệu lab:** cả 6 IP đều là IP private hoặc loopback,
nên trạng thái là `NOT_APPLICABLE` và **không có request nào được gửi đi**.
Đây là kết quả đúng: IP nội bộ không có danh tiếng công khai. Đặc tả cũng yêu
cầu không tra IP private. Kết quả mẫu ở
[sample-output/enriched_iocs.json](sample-output/enriched_iocs.json).

Muốn thấy dữ liệu thật thì chạy lệnh `--ioc` với một IP công khai, ví dụ
`8.8.8.8`. Gọi VirusTotal sẽ chậm 15 giây mỗi lần vì công cụ tự chờ cho đúng
giới hạn 4 request/phút.

## 3. Các trạng thái

| Trạng thái | Ý nghĩa | Có được coi là an toàn không? |
|---|---|---|
| `OK` | Nguồn trả dữ liệu (số engine malicious, điểm abuse, ...) | Tùy dữ liệu, sẽ được chấm điểm ở Bước 3 |
| `NOT_FOUND` | VirusTotal trả 404: chưa từng thấy IOC này | **Không** |
| `NOT_APPLICABLE` | Cố ý không tra (IP private, nguồn không hỗ trợ loại IOC) | **Không** |
| `UNKNOWN` | Không lấy được câu trả lời: thiếu key, timeout, lỗi HTTP, hết quota, JSON hỏng | **Không**, rủi ro giữ ở mức chưa biết |

`overall_status` của mỗi IOC: `ENRICHED` (có ít nhất một nguồn trả `OK`),
`NO_PROVIDER_RECORD`, `NOT_APPLICABLE` hoặc `UNKNOWN`.

AbuseIPDB trả HTTP 200 cả với IP chưa ai báo cáo (`totalReports = 0`). Kết quả
đó vẫn là `OK` nhưng chỉ có nghĩa là "chưa có báo cáo", không có nghĩa là
"sạch".

## 4. Cách code hoạt động

```
extracted_iocs.json ─▶ enrich_indicators ─▶ [VirusTotal, AbuseIPDB] ─▶ enriched_iocs.json
                              │                      │
                         ResultCache            RateLimiter
                        (SQLite, 24 giờ)      (VT: 15 giây/lần)
```

- `enrichers/base.py`
  - `Provider.lookup()`: luồng chung cho mọi nguồn. Kiểm tra IOC có được phép
    tra không, kiểm tra API key, chờ cho đúng giới hạn tốc độ, gọi HTTP, rồi
    chuyển mọi lỗi thành `UNKNOWN` kèm lý do.
  - Gặp HTTP 401/403 (sai key) hoặc 429 (hết quota): công cụ **tắt nguồn đó
    cho đến hết lượt chạy**, để không gửi hàng trăm request hỏng.
  - `RateLimiter`: giữ khoảng cách tối thiểu giữa hai lần gọi.
  - `ResultCache`: lưu câu trả lời `OK`/`NOT_FOUND` vào
    `output/enrichment_cache.sqlite`. Chạy lại trong 24 giờ thì không tốn
    quota. Lỗi thì không lưu, để lần sau thử lại. Câu SQL dùng tham số `?`,
    không ghép chuỗi.
  - `urllib_transport`: hàm gọi HTTPS thật. Test thay hàm này bằng hàm giả,
    nên khi chạy test không có request thật nào và không tốn quota.
- `enrichers/virustotal.py`, `enrichers/abuseipdb.py`: mỗi file chỉ làm hai
  việc. `build_request` tạo URL và header, `parse` đọc JSON và lấy các trường
  mà đặc tả yêu cầu.
- `enrichers/enrich.py`: chạy qua từng IOC, gom kết quả, tính
  `overall_status`, áp `--max-requests`, đọc `.env`.

Mỗi kết quả lưu `provider`, `queried_at` (UTC) và `cached`. Nhờ đó báo cáo ở
Bước 4 truy ngược được nguồn và thời điểm tra. Dữ liệu gốc của Bước 1
(`references`, `first_seen`, ...) được giữ nguyên.

## 5. Kiểm thử

```bash
python3 -m unittest -v        # 34 test, không cần mạng, không cần key
```

`tests/test_enrichment.py` dùng **phản hồi giả lập** (test double). Chúng có
cấu trúc giống ví dụ trong tài liệu chính thức nhưng chỉ dùng để kiểm tra code
đọc JSON và xử lý lỗi đúng, không bao giờ được ghi vào báo cáo. IP trong test
là dải dành cho tài liệu `203.0.113.0/24` và `198.51.100.0/24` (RFC 5737).
Các test bao gồm: đọc đúng các trường, 404 thành `NOT_FOUND`, IP private không
bị gửi đi, thiếu key, timeout, JSON hỏng, lỗi 503, key sai thì dừng, 429 thì
dừng, giới hạn tốc độ, cache, `--max-requests`.

**Kiểm thử thật (bạn tự làm trên máy có Internet):**

1. Không điền key, chạy `enrich --ioc 8.8.8.8`: phải ra `UNKNOWN` với lý do
   "no API key".
2. Điền key sai: phải ra `UNKNOWN` với lý do "HTTP 401", và chỉ gửi 1 request.
3. Điền key đúng: phải ra `OK` kèm số liệu thật. So với trang web VirusTotal
   và AbuseIPDB cho cùng IP.
4. Chạy lại lệnh ở bước 3: kết quả có `(cache)`.

## 6. Danh sách ảnh chụp nên thu thập

- [ ] `python3 -m unittest -v` → 34 test OK
- [ ] `enrich` trên inventory lab → 6 IOC `NOT_APPLICABLE`, 0 request
- [ ] `enrich --ioc 8.8.8.8` khi chưa có key → `UNKNOWN`
- [ ] `enrich --ioc 8.8.8.8` khi đã có key → `OK`, cạnh ảnh trang web VirusTotal/AbuseIPDB của cùng IP
- [ ] Chạy lại → `(cache)`
- [ ] `.env` **không** xuất hiện trong `git status`

## 7. Hạn chế đã biết

- Dữ liệu lab không có IOC công khai, nên tiêu chí "IOC công khai nhận được phản
  hồi" phải kiểm bằng `--ioc`. Môi trường phát triển của Claude bị chặn ra
  virustotal.com và abuseipdb.com: lệnh đã chạy ở đó và trả đúng `UNKNOWN`
  (network error). Phần gọi thật cần bạn chạy trên máy của mình.
- VirusTotal gói Public không được dùng cho mục đích thương mại.
- `reputation` của VirusTotal là điểm do cộng đồng bình chọn, không phải xác
  suất độc hại. Chưa có chấm điểm rủi ro: phần đó làm ở Bước 3.
- URL chưa được trích ở Bước 1 nên chưa được tra.
- Cache 24 giờ có thể trả dữ liệu cũ. Dùng `--no-cache` khi cần dữ liệu mới
  nhất.
