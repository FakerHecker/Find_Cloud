# Cloud Host Inspector

Ứng dụng web phân tích sâu để ước lượng:
- IP public đang phục vụ domain
- Lớp edge/CDN/WAF
- Cloud provider có khả năng cao
- Ứng viên origin IP (nếu có tín hiệu trực tiếp)

## Cách chạy nhanh

```bash
npm install
npm start
```

Truy cập [http://localhost:3000](http://localhost:3000)

## Cơ chế phân tích “sâu hơn”

### 1) DNS nhiều lớp
- A / AAAA
- CNAME chain
- NS, TXT, MX, SOA
- Reverse DNS (PTR) theo từng IP

### 2) IP intelligence
- Tra metadata từ `ipinfo.io`
- Fallback `ipwho.is`
- Fallback thêm BGP ASN lookup (`api.bgpview.io`)

### 3) HTTP/TLS fingerprint
- Thu thập response headers
- Thu thập TLS certificate (CN/SAN/issuer)
- So khớp dấu hiệu edge (Cloudflare/Akamai/Fastly/...)

### 4) Direct IP probe (điểm nâng cấp chính)
- Với từng IP A/AAAA, app gửi request trực tiếp tới IP nhưng giữ `Host: <domain>`
- Thử HTTPS trước, nếu lỗi thì thử HTTP
- Phân loại tạm:
  - `origin`: cert/domain match và không có dấu hiệu edge rõ
  - `edge`: có fingerprint edge
  - `unknown`: chưa đủ tín hiệu

### 5) Scoring provider đa tín hiệu
- Tính điểm theo CNAME/NS/TXT/PTR
- Tính điểm theo org/asn/ip
- Tính điểm theo headers/cert/probe
- Xuất `cloudHints.providers` theo thứ tự điểm giảm dần + evidence

## Cách đọc kết quả quan trọng

- `cloudHints.conclusion`: kết luận tổng quan
- `cloudHints.classification.likelyLayers`: edge/origin hint
- `hosting.likelyOriginIp`: IP origin nghi ngờ nhất (nếu có)
- `hosting.candidates[]`: danh sách ứng viên IP + score + layer
- `ipInsights[].probe`: kết quả deep probe từng IP

## Giới hạn thực tế

- Nếu website che origin tốt bằng CDN/WAF, không thể đảm bảo tìm ra origin thật 100%.
- Kết quả mang tính “evidence-based inference” (suy luận theo bằng chứng quan sát), không phải xác nhận pháp lý tuyệt đối.
- ASN/org có thể thay đổi theo thời gian hoặc nhà mạng trung gian.
