# Remote Power Control

Điều khiển máy Windows 11 do bạn sở hữu qua Cloudflare Worker + D1. Mã nguồn lưu trong repository GitHub public; giao diện vẫn yêu cầu cả mật khẩu ứng dụng và Google OAuth cho đúng tài khoản đã xác minh `phongmythuan@gmail.com`. Agent dùng Bearer token riêng, kết nối outbound HTTPS.

## Giới hạn và bảo mật

- Hỗ trợ `WAKE`, `SLEEP`, `HIBERNATE`. `WAKE` giữ máy thức hoặc cho phép Wake Timer của Windows đánh thức máy từ Sleep/Hibernate để kiểm tra lệnh.
- Nhật ký lệnh chỉ hiển thị tối đa 24 giờ. Khi có truy cập status/agent, Worker dọn bản ghi quá hạn (tối đa một lần mỗi 15 phút cho mỗi Worker instance). Khi tài khoản Cloudflare hết hạn mức Cron Trigger, bản ghi sẽ được dọn ở request kế tiếp thay vì bằng lịch nền.
- **Không bật máy đã tắt nguồn hoàn toàn**; không dùng Wake-on-LAN và không mở cổng inbound trên router.
- Mật khẩu ứng dụng chỉ lưu dưới dạng hash PBKDF2-SHA256 theo 4 bước liên tiếp, mỗi bước 100.000 vòng để phù hợp giới hạn WebCrypto của Cloudflare. Hash sau khi reset được lưu trong D1; Worker secret là giá trị khởi tạo/fallback. Google OAuth client secret, token agent và khóa ký session chỉ lưu trong Worker secrets.
- Google OAuth kiểm tra chữ ký JWT bằng Google JWKS, `aud`, `nonce`, email chính xác và `email_verified`; có PKCE/state, session 12 giờ và giới hạn 5 lần nhập sai mật khẩu mỗi IP trong 15 phút.
- `win11-agent/config.json` chứa token agent và đã được gitignore. Không commit file cấu hình, token hoặc `.dev.vars`.
- Chỉ cài agent trên máy bạn quản trị. Lệnh Sleep/Hibernate làm gián đoạn phiên đang mở.

## 1. Tạo database và Worker

Yêu cầu Node.js/npm, Wrangler CLI đã đăng nhập bằng tài khoản Cloudflare của bạn và quyền tạo Workers/D1.

```powershell
cd cloudflare
npm ci
npx wrangler d1 create remote-power-control
```

Database `remote-power-control` đã được tạo và `database_id` đã được điền trong `wrangler.toml`. Nếu bạn tạo database khác, thay `database_id` trong file này bằng giá trị Wrangler trả về. Áp dụng schema và deploy Worker lần đầu:

```powershell
npm run db:apply:remote
npm run deploy
```

Ghi lại URL `https://remote-power-control.<workers-subdomain>.workers.dev` Wrangler in ra. Trước khi cấu hình secrets, API không hoạt động; chỉ trang đăng nhập được phục vụ.

## 2. Tạo Google OAuth client riêng

Trong [Google Cloud Console](https://console.cloud.google.com/):

1. Tạo/chọn project riêng và cấu hình Google Auth Platform / OAuth consent screen.
2. Chọn loại **External**; nếu ứng dụng đang ở chế độ Testing, thêm `phongmythuan@gmail.com` làm test user. Không cần thêm email nào khác.
3. Tạo OAuth client ID loại **Web application**.
4. Authorized redirect URI đã được thêm vào **KOLY Web Client**: `https://remote-power-control.phongmythuan.workers.dev/auth/google/callback`.
5. Giữ lại Client ID và Client Secret; không commit hoặc gửi chúng vào chat.
6. Nếu OAuth consent screen đang ở chế độ Testing, thêm `phongmythuan@gmail.com` vào danh sách test users. Chỉ tài khoản này mới vượt qua kiểm tra phía Worker.

Google không cho xem lại Client Secret cũ. Nếu bạn không lưu secret đó, tạo thêm một Client Secret trong trang OAuth client; không xóa callback cũ hoặc client secret khác.

## 3. Đặt hai yếu tố đăng nhập và secrets

Client ID mặc định đã được điền theo **KOLY Web Client** bạn gửi. Từ PowerShell tại thư mục dự án, chạy script rồi nhập Client Secret mới và mật khẩu ứng dụng theo lời nhắc (các giá trị nhập được ẩn):

```powershell
.\cloudflare\scripts\configure-private-auth.ps1 -WorkerUrl "https://remote-power-control.<workers-subdomain>.workers.dev"
```

Thay URL mẫu bằng URL Worker đã deploy. Script yêu cầu mật khẩu ứng dụng và xác nhận trước (tối thiểu 14 ký tự), sau đó mới hỏi Client Secret để tránh nhập mất secret nếu mật khẩu chưa đạt yêu cầu. Các giá trị nhập được ẩn. Script tạo token ngẫu nhiên, gửi secrets vào Wrangler, deploy Worker, rồi ghi agent config vào `win11-agent/config.json`. Mật khẩu thô không được lưu/hiển thị. Client ID có thể đổi bằng `-GoogleClientId` nếu cần.

Sau khi deploy phiên bản có luồng khôi phục, đổi mật khẩu bằng liên kết **Đặt lại mật khẩu bằng Google** trên trang đăng nhập. Chỉ `phongmythuan@gmail.com` được phép; xác nhận reset dùng một lần, hết hạn sau 10 phút. Worker tự tạo PBKDF2 hash và lưu trong D1; mật khẩu không được gửi qua email. Các lần đăng nhập bình thường vẫn yêu cầu cả mật khẩu và Google OAuth.

Với Worker đã cài từ trước, áp dụng các bảng mới trước khi deploy phiên bản này:

```powershell
cd .\cloudflare
npm run db:apply:remote
npm run deploy
```

Đăng nhập trang Worker bằng mật khẩu ứng dụng trước, sau đó chọn tài khoản Google. Chỉ tài khoản Google đã xác minh `phongmythuan@gmail.com` được chấp nhận. Session tự hết hạn sau 12 giờ; nhấn **Đăng xuất** để kết thúc phiên sớm.

## 4. Cài Windows agent

`configure-private-auth.ps1` đã tạo `win11-agent/config.json`. Nếu chạy agent trên máy Windows khác, sao chép file cấu hình này bằng kênh riêng an toàn; không đưa lên GitHub hoặc gửi qua chat. Trên máy đích, cài Python 3.10+ rồi kiểm tra:

```powershell
python win11-agent\power_agent.py --mode=wake-check
python win11-agent\power_agent.py --mode=daemon
.\win11-agent\scripts\check_power_modes.ps1
```

Bật **Allow wake timers** trong Windows Power Options. Để đăng ký chạy nền khi đăng nhập và wake-check mỗi 15 phút, mở PowerShell bằng **Run as administrator**:

```powershell
.\win11-agent\scripts\register_tasks.ps1 -PythonwPath "C:\Path\To\Python\pythonw.exe"
```

Có thể đổi chu kỳ bằng `-WakeIntervalMinutes 30`. Kiểm tra Task Scheduler và `powercfg /waketimers`; khả năng wake phụ thuộc phần cứng, BIOS/UEFI và chính sách nguồn Windows.

## 5. API

Các API yêu cầu Bearer token agent hoặc session đã qua đủ hai bước đăng nhập. Agent chỉ được cấp cấu hình trên máy đích.

| Method / path | Mục đích |
|---|---|
| `GET /api/status?machine_id=win11-main` | Trạng thái và 20 log gần nhất |
| `POST /api/command` | Đặt desired state |
| `GET /api/poll?machine_id=win11-main&mode=daemon` | Agent lấy trạng thái |
| `GET /api/poll?machine_id=win11-main&mode=wake-check` | Wake-check lấy trạng thái |
| `POST /api/ack` | Agent cập nhật trạng thái thực tế |

Payload đặt lệnh:

```json
{
  "machine_id": "win11-main",
  "desired_state": "SLEEP",
  "source": "web-ui",
  "sleep_delay_sec": 15
}
```

## 6. Luồng hoạt động

Daemon poll Worker theo chu kỳ. Khi nhận SLEEP/HIBERNATE, agent chờ khoảng đệm, poll lại để tránh ngủ nhầm nếu lệnh đã đổi sang WAKE, ghi nhận trạng thái rồi yêu cầu Windows chuyển nguồn. Wake-check thử kết nối lại khi mạng chưa sẵn sàng; nếu không liên lạc được hoặc không kiểm tra được lệnh cuối, nó **để máy thức** thay vì ngủ. Sau khi Windows đánh thức máy theo lịch, Wake-check đọc desired state; nếu là WAKE, máy tiếp tục thức để có thể kết nối bằng công cụ điều khiển desktop của bạn.
