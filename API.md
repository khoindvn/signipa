# SignApps Public API

- **Base URL:** `https://signipa-whml.onrender.com` (gọi trực tiếp máy chủ API, không đi qua `signapps.pages.dev` để khỏi tốn giới hạn request của Cloudflare Pages)
- **CORS:** Bật sẵn cho mọi domain (`*`), gọi trực tiếp từ frontend website khác được.
- **Trang xem docs trực tiếp:** `https://signipa-whml.onrender.com/api/docs`

---

## 1. Lấy danh sách ứng dụng hỗ trợ

```http
GET /api/v1/apps
```

Danh sách `appId` hợp lệ: `esign2`, `feather`, `gbox`, `ksign`, `lcsign`, `scarlet`.

---

## 2. Kiểm tra chứng chỉ (HSD + trạng thái thu hồi)

```http
POST /api/v1/check-cert
Content-Type: multipart/form-data
```

| Trường | Bắt buộc | Mô tả |
| --- | --- | --- |
| `files` | Có | 1 tệp `.zip` hoặc gửi 2 tệp `.p12` + `.mobileprovision` |
| `password` | Không | Mật khẩu `.p12` (mặc định đọc `cert.txt` trong `.zip` hoặc `1`) |

**Ví dụ cURL:**
```bash
curl -X POST https://signipa-whml.onrender.com/api/v1/check-cert \
  -F "files=@cert.zip" \
  -F "password=1"
```

**Phản hồi:**
```json
{
  "success": true,
  "cert": {
    "commonName": "iPhone Developer: ...",
    "teamName": "Team Name",
    "teamId": "XXXXXXXXXX",
    "expiresAt": "2027-12-10T15:48:21+00:00",
    "expiresDisplay": "10/12/2027",
    "daysLeft": 355,
    "deviceCount": 1,
    "provisionsAll": false,
    "revocationStatus": "good",
    "revoked": false
  }
}
```

Giá trị `revocationStatus`: `good` (chưa thu hồi), `revoked` (đã thu hồi), `expired` (hết hạn), `unknown` (không kiểm tra được).

---

## 3. Ký IPA trong 1 lần gọi (Khuyên dùng cho website khác)

```http
POST /api/v1/sign
Content-Type: multipart/form-data
```

| Trường | Bắt buộc | Mô tả |
| --- | --- | --- |
| `appId` | Có | `esign2`, `feather`, `gbox`, `ksign`, `lcsign`, hoặc `scarlet` |
| `files` | Có | 1 tệp `.zip` chứng chỉ (hoặc gửi riêng `p12` và `mobileprovision`) |
| `password` | Không | Mật khẩu `.p12` (mặc định đọc `cert.txt` hoặc `1`) |
| `appName` | Không | Đổi tên hiển thị ứng dụng |
| `bundleId` | Không | Đổi Bundle ID ứng dụng |

### Ví dụ JavaScript (`fetch`)
```js
const form = new FormData();
form.append("appId", "esign2");
form.append("files", certZipFile); // hoặc append("p12", p12File) + append("mobileprovision", mpFile)
form.append("password", "1");

const res = await fetch("https://signipa-whml.onrender.com/api/v1/sign", {
  method: "POST",
  body: form,
});
const data = await res.json();

if (data.success) {
  console.log("Cài OTA:", data.installUrl);
  console.log("Tải IPA:", data.downloadUrl);
  console.log("Trang cài:", data.shortUrl);
  console.log("QR SVG:", data.qrSvg);
}
```

### Ví dụ PHP (cURL)
```php
<?php
$ch = curl_init("https://signipa-whml.onrender.com/api/v1/sign");
curl_setopt_array($ch, [
  CURLOPT_POST => true,
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_POSTFIELDS => [
    "appId" => "esign2",
    "p12" => new CURLFile("/path/to/cert.p12"),
    "mobileprovision" => new CURLFile("/path/to/cert.mobileprovision"),
    "password" => "1",
  ],
]);
$res = json_decode(curl_exec($ch), true);
curl_close($ch);

// $res["installUrl"] -> itms-services://...
// $res["downloadUrl"] -> https://signipa-whml.onrender.com/signed/.../app.ipa
```

**Phản hồi:**
```json
{
  "success": true,
  "id": "d6614defdeba",
  "appId": "esign2",
  "appName": "ESign",
  "bundleId": "p3.xyz.khoindvn.esign.rebuilt",
  "version": "5.0.2",
  "sizeBytes": 2912345,
  "installUrl": "itms-services://?action=download-manifest&url=https://signipa-whml.onrender.com/signed/d6614defdeba/manifest.plist",
  "manifestUrl": "https://signipa-whml.onrender.com/signed/d6614defdeba/manifest.plist",
  "downloadUrl": "https://signipa-whml.onrender.com/signed/d6614defdeba/app.ipa",
  "shortUrl": "https://signipa-whml.onrender.com/install?id=d6614defdeba",
  "qrSvg": "<svg ...>...</svg>",
  "cert": {
    "commonName": "iPhone Developer: ...",
    "teamId": "XXXXXXXXXX",
    "expiresDisplay": "10/12/2027",
    "daysLeft": 355,
    "revocationStatus": "good",
    "revoked": false
  }
}
```

---

## 4. Lấy lại thông tin phiên đã ký

```http
GET /api/v1/signed/{id}
```

Trả về JSON link `installUrl`, `manifestUrl`, `downloadUrl`, `shortUrl`. File đã ký được lưu tạm **tối đa 30 phút** (tối đa 8 bản gần nhất trên gói Free).

---

## 5. Nhúng lấy UDID trên Safari iOS

Cho nút trên website của bạn trỏ thẳng tới:
```html
<a href="https://signipa-whml.onrender.com/api/udid.mobileconfig">Lấy UDID thiết bị</a>
```

Sau khi cài hồ sơ trên iPhone/iPad, thiết bị sẽ tự mở lại `https://signipa-whml.onrender.com/?udid=<UDID>`.
