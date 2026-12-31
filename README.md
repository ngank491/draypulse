# DrayPulse

[![CI](https://github.com/ngank491/draypulse/actions/workflows/ci.yml/badge.svg)](https://github.com/ngank491/draypulse/actions/workflows/ci.yml)
[![Bản mới nhất](https://img.shields.io/github/v/release/ngank491/draypulse?label=b%E1%BA%A3n%20m%E1%BB%9Bi%20nh%E1%BA%A5t)](https://github.com/ngank491/draypulse/releases/latest)

**Theo dõi router DrayTek Vigor ngay trong mạng của bạn, và nhận tin Telegram hoặc Zalo khi có sự cố.**

DrayPulse cho biết đường Internet nào đang lỗi, ai đang dùng mạng, VPN nào đang kết nối và router có quá tải không. Phần mềm chỉ gồm một file chạy, có giao diện web tiếng Việt, không cần cài thêm database. Chạy được trên Windows, Linux, macOS, Raspberry Pi, Docker và Home Assistant OS.

[Tải bản mới nhất](https://github.com/ngank491/draypulse/releases/latest) · [Cài đặt](#cài-đặt) · [Kết nối router](#kết-nối-router) · [Hướng dẫn chi tiết](docs/HUONG-DAN.md)

![Trang tổng quan router: CPU, RAM, session, cổng, WAN và biểu đồ lưu lượng](docs/screenshots/tong-quan-router.png)

<table>
<tr>
<td width="50%"><img src="docs/screenshots/giao-dien-toi.png" alt="Biểu đồ lưu lượng, CPU và RAM với giao diện tối"><br><sub>Biểu đồ lưu lượng, CPU và RAM (giao diện tối)</sub></td>
<td width="50%"><img src="docs/screenshots/wan.png" alt="Tab WAN: link, Internet, ping và IP public của từng đường"><br><sub>Từng đường WAN: link, Internet, ping, IP public</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/so-do-mang.png" alt="Sơ đồ mạng"><br><sub>Sơ đồ mạng kéo thả</sub></td>
<td width="50%"><img src="docs/screenshots/kiem-tra-ai.png" alt="Báo cáo kiểm tra bảo mật và hiệu suất"><br><sub>Kiểm tra bảo mật và hiệu suất, kèm cách khắc phục</sub></td>
</tr>
</table>

<sub>Ảnh chụp từ chế độ dùng thử, với router Vigor2927 mô phỏng.</sub>

## Tính năng

**Theo dõi**

- **Nhiều router trên một màn hình**: CPU, RAM, session NAT, firmware, thời gian chạy và các vấn đề cần xem.
- **Nhiều đường WAN**: tình trạng link và Internet của từng đường, IP public và sự kiện khi IP thay đổi.
- **Client**: tên máy, hãng, IP, MAC, cổng LAN và VLAN. Có thể đặt tên riêng cho từng thiết bị.
- **VLAN và VPN**: client và mức dùng DHCP của từng VLAN; các kết nối LAN-to-LAN và Remote Dial-in.
- **Camera, switch, AP, NAS…**: ping định kỳ, độ trễ và tỷ lệ sẵn sàng 24 giờ.
- **Biểu đồ** lưu lượng, CPU và RAM từ 1 giờ đến 30 ngày, xem nhiều cổng cùng lúc.
- **Thiết bị đang truy cập gì**: IP, cổng và dịch vụ đích, lấy từ Firewall log của router.

**Cảnh báo**

- Gửi qua **Telegram** và **Zalo** khi mất router, WAN, Internet hoặc thiết bị; khi DHCP hay session NAT sắp đầy; khi VLAN bị đổi cấu hình hoặc có DHCP server lạ trong mạng.
- Chỉ báo sau nhiều lần kiểm tra lỗi liên tiếp để tránh báo nhầm. Tin chưa gửi được sẽ tự gửi lại, giữ tối đa 24 giờ.
- Có bản tin hằng ngày. Bot trả lời lệnh `/status`.

**Xử lý và kiểm tra**

- **Chặn client ra Internet** theo MAC bằng Firewall của router, nên thiết bị đổi IP vẫn bị chặn. Tính năng này tắt mặc định. Luật do bạn tự tạo trên router được giữ nguyên.
- **Kiểm tra bảo mật và hiệu suất**: quản trị từ Internet, SNMP community mặc định, Telnet, VPN PPTP, firmware cũ… Phần này chạy trên máy bạn, không cần AI.
- **Trợ lý AI** (tuỳ chọn): Claude, ChatGPT, Gemini, DeepSeek hoặc mô hình chạy tại chỗ bằng Ollama. Mật khẩu và community không bao giờ được gửi đi. IP public và MAC có thể được che.

Có hai loại tài khoản, quản trị viên và người xem. Giao diện có chế độ sáng, tối hoặc theo hệ thống.

## Dùng thử không cần router

Trên Linux hoặc macOS:

```bash
./draypulse -demo -data ./demo-data
```

Trên Windows:

```powershell
.\draypulse.exe -demo -data .\demo-data
```

Mở `http://localhost:8080`. Lệnh này tạo một router Vigor2927 mô phỏng có 2 WAN, 2 VPN và 10 client. WAN2 mất Internet 2 phút trong mỗi 15 phút để bạn thấy cảnh báo hoạt động.

## Cài đặt

Ở lần chạy đầu, DrayPulse hiện một **mã khởi tạo**. Mở `http://<IP-máy-cài>:8080`, nhập mã này rồi tạo tài khoản quản trị.

### Windows

1. Tải `draypulse-<phiên bản>-windows-amd64.zip` ở [trang phát hành](https://github.com/ngank491/draypulse/releases/latest) rồi giải nén.
2. Nhấp đúp `draypulse.exe`. Mã khởi tạo hiện trong cửa sổ vừa mở.

Dữ liệu nằm trong thư mục `data` cạnh file chạy. DrayPulse ngừng theo dõi khi bạn đóng cửa sổ này.

### Linux và Raspberry Pi

Chọn gói theo kết quả của lệnh `uname -m`: `x86_64` dùng **amd64**, `aarch64` dùng **arm64**. Trong thư mục chứa gói vừa tải:

```bash
tar xzf draypulse-*-linux-amd64.tar.gz
cd draypulse-*-linux-amd64
sudo sh ./install.sh
```

Script cài DrayPulse thành dịch vụ systemd, tự chạy khi khởi động máy, rồi in ra địa chỉ và mã khởi tạo. Dữ liệu nằm trong `/var/lib/draypulse`.

- Đổi cổng web: `sudo sh ./install.sh --port 9090`
- Bật HTTPS bằng chứng chỉ tự ký: `sudo sh ./install.sh --tls auto` (tắt: `--tls off`)
- Xem ai đã đăng nhập hoặc thay đổi cài đặt: `sudo journalctl -u draypulse | grep "truy cập:"`
- Gỡ cài đặt, giữ lại dữ liệu: `sudo sh ./install.sh --uninstall`

Script chưa hỗ trợ **armv7** (Raspberry Pi OS 32-bit). Với gói này, hãy chạy trực tiếp `./draypulse -data ./data`.

### macOS

Tải gói **darwin-arm64** (chip Apple) hoặc **darwin-amd64** (chip Intel), giải nén rồi chạy trong Terminal:

```bash
./draypulse -data ./data
```

### Docker

```bash
docker run -d --name draypulse --restart unless-stopped \
  -p 8080:8080 -p 5514:5514/udp \
  -v draypulse-data:/data \
  ghcr.io/ngank491/draypulse:latest
```

Xem mã khởi tạo bằng `docker logs draypulse`. Nếu dùng Docker Compose, lấy file [compose.yaml](compose.yaml).

Nếu dùng chức năng **chặn client**, hãy thêm IP và MAC của máy chạy Docker vào *Cài đặt → Chặn client an toàn → Không bao giờ chặn*. Từ trong container, DrayPulse không nhìn thấy địa chỉ của máy chủ nên không tự tránh chặn nhầm được.

### Home Assistant OS

1. Vào **Settings → Add-ons → Add-on Store → ⋮ → Repositories**, thêm `https://github.com/ngank491/draypulse`.
2. Cài **DrayPulse**, đặt `admin_password` trong phần cấu hình rồi bấm **Start**.

### Nâng cấp

Dữ liệu được giữ nguyên. Nên tải một bản sao lưu trước khi nâng cấp.

| Cách cài | Cách nâng cấp |
|---|---|
| Windows, macOS | Dừng DrayPulse, thay file chạy bằng bản mới rồi mở lại |
| Linux | Giải nén gói mới và chạy lại `sudo sh ./install.sh`. Cổng và các tham số của dịch vụ được giữ nguyên |
| Docker | Tải image mới bằng `docker pull`, rồi tạo lại container với cùng volume |
| Home Assistant | Bấm **Update** trong trang add-on |

## Kết nối router

Ví dụ dưới đây dùng `192.168.1.4` làm IP của máy chạy DrayPulse.

1. **Bật SNMP** (nên có): vào *System Maintenance → SNMP*, bật SNMP Agent, đặt Get Community khó đoán và Manager Host IP là `192.168.1.4`.
2. **Bật SSH cho LAN** (nên có): vào *System Maintenance → Management*. Không bật "Allow management from the Internet".
3. **Gửi syslog** (tuỳ chọn): vào *System Maintenance → SysLog / Mail Alert*, gửi về `192.168.1.4`. Dùng cổng UDP 514, hoặc 5514 nếu bạn chạy Docker hay Home Assistant.
4. **Thêm router**: trong DrayPulse, vào **Router → Thêm router**, nhập thông tin, bấm **Kiểm tra kết nối**, chọn các WAN cần theo dõi rồi lưu.

Mục **🛠 Tạo lệnh cấu hình router** trong form này sinh sẵn community ngẫu nhiên và các lệnh cần chạy trên router của bạn.

| Nguồn | Dữ liệu đọc được |
|---|---|
| SNMP v1, v2c, v3 | CPU, RAM, model, firmware, lưu lượng từng cổng, VPN |
| SSH hoặc Telnet | Chi tiết WAN, IP public, client, VLAN, session NAT, VPN LAN-to-LAN (khi SNMP không có), kiểm tra Internet từng WAN, chặn client |
| Syslog | VPN kết nối/ngắt, WAN lên/xuống, đăng nhập quản trị, thiết bị đang truy cập gì |

Xem từng bước và cách xử lý sự cố trong [hướng dẫn chi tiết](docs/HUONG-DAN.md). Hướng dẫn này cũng có trong menu **Hướng dẫn** của phần mềm.

### Router hỗ trợ

| Model | Mức kiểm tra |
|---|---|
| Vigor 3912S (4.4.3.2), Vigor2926 plus (4.4.3) | Đã thử trên router thật |
| Vigor 2927, 2927Lac (4.4–4.5) | Theo mẫu output đã công bố, chưa thử trên router thật |
| Vigor 2962 (4.3) | Theo dữ liệu SNMP đã công bố, chưa thử trên router thật |
| Vigor 3900, 2960 và các model DrayOS 5 (2136ax, 2767, 167) | Chỉ dùng được phần SNMP chuẩn; SSH/Telnet chưa hỗ trợ đầy đủ |

Các model DrayOS 3.9 và 4.x khác có thể dùng được nhưng chưa được kiểm tra. Nếu router của bạn hiển thị sai, hãy [báo lỗi](https://github.com/ngank491/draypulse/issues) kèm model và phiên bản firmware. Nhớ xoá mật khẩu, IP public và MAC trước khi gửi.

## Tuỳ chọn

| Cờ | Biến môi trường | Ý nghĩa |
|---|---|---|
| `-data` | `DRAYPULSE_DATA` | Thư mục dữ liệu, mặc định `data` |
| `-listen` | `DRAYPULSE_LISTEN` | Địa chỉ và cổng web, mặc định `:8080` |
| `-syslog` | `DRAYPULSE_SYSLOG` | Cổng UDP nhận syslog, mặc định `:514,:5514`; `off` để tắt. Trên Linux, cổng 514 cần quyền root hoặc `CAP_NET_BIND_SERVICE` |
| `-tls auto` | `DRAYPULSE_TLS=auto` | Bật HTTPS bằng chứng chỉ tự ký |
| `-tls-cert`, `-tls-key` | `DRAYPULSE_TLS_CERT`, `DRAYPULSE_TLS_KEY` | Bật HTTPS bằng chứng chỉ của bạn |
| `-trust-proxy` | `DRAYPULSE_TRUST_PROXY` | Tin header `X-Forwarded-*`; chỉ bật khi đứng sau reverse proxy. IP người dùng là địa chỉ **cuối** trong `X-Forwarded-For` |
| `-cookie-secure` | `DRAYPULSE_COOKIE_SECURE` | Luôn đặt cookie `Secure` |
| `-demo` | `DRAYPULSE_DEMO` | Tạo router mô phỏng để dùng thử |
| | `DRAYPULSE_ADMIN_PASSWORD` | Tạo tài khoản `admin` ở lần chạy đầu, không cần mã khởi tạo |

## Vận hành

**Sao lưu.** Vào **Cài đặt → Tải bản sao lưu**. File `secret.key` trong thư mục dữ liệu cần được giữ riêng: thiếu file này thì không giải mã được mật khẩu router và token đã lưu.

**Khôi phục.** Dừng DrayPulse, chép bản sao lưu vào `<thư mục dữ liệu>/draypulse.db`, giữ nguyên `secret.key` rồi mở lại.

**Quên mật khẩu.** Dừng DrayPulse rồi chạy lệnh sau với thư mục dữ liệu của bạn:

```bash
draypulse reset-password -data <thư mục dữ liệu> admin "MatKhauMoi123"
```

**Dọn lịch sử.** Dữ liệu cũ được xoá tự động, mặc định sau 30 ngày. Đổi số ngày trong **Cài đặt**.

## Bảo mật

- Dữ liệu nằm trên máy của bạn. Nên dùng DrayPulse trong LAN hoặc qua VPN, không mở cổng web ra Internet.
- Mật khẩu router, community và token được mã hoá AES-256-GCM, không bao giờ trả về giao diện. Mật khẩu đăng nhập được băm bằng PBKDF2-SHA256.
- DrayPulse chỉ gửi tới router các lệnh **xem** trong danh sách cố định. Riêng tính năng chặn client có danh sách lệnh ghi riêng và chỉ hoạt động khi bạn bật.
- Khoá SSH của router được lưu ở lần kết nối đầu. Nếu khoá đổi, DrayPulse cảnh báo và không gửi mật khẩu cho tới khi bạn chấp nhận khoá mới.

## Phát triển

Viết bằng Go. Giao diện là HTML, CSS và JavaScript thuần trong `internal/app/web`, được nhúng vào file chạy nên không cần bước build riêng.

```bash
go run . -demo -data ./data
```

```bash
go test -race ./...
```

```bash
VERSION=0.9.0 ./scripts/build.sh
```

Lệnh cuối tạo gói cho mọi nền tảng trong `dist/`. Khi đẩy tag `v*`, CI tự tạo gói phát hành và image Docker. Định dạng dữ liệu của DrayOS và nguồn tham khảo nằm trong [docs/DRAYTEK-NGUON.md](docs/DRAYTEK-NGUON.md).

## Giấy phép

[MIT](LICENSE). DrayPulse là dự án độc lập, không thuộc DrayTek.
