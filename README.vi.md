# fleet-manager

[![CI](https://github.com/buihuynhhung/linux-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/buihuynhhung/linux-manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/buihuynhhung/linux-manager)](https://github.com/buihuynhhung/linux-manager/releases/latest)
[![Container image](https://img.shields.io/badge/ghcr.io-linux--manager-2496ED?logo=docker&logoColor=white)](https://github.com/buihuynhhung/linux-manager/pkgs/container/linux-manager)
[![License: MIT](https://img.shields.io/github/license/buihuynhhung/linux-manager)](LICENSE)

[English](README.md) · **Tiếng Việt**

**Quản lý cả dàn máy Ubuntu của công ty từ một trang web: biết máy nào đang bật, máy nào thiếu bản vá, rồi bấm một nút để cập nhật, khởi động lại hay tắt máy.**

Tự host, viết bằng Rust, gồm đúng hai binary. Không cần Landscape, Ubuntu Pro, Ansible hay một máy chủ cơ sở dữ liệu riêng. Hợp với văn phòng có vài chục máy trạm, kể cả máy ở chi nhánh hay ở nhà nối về qua VPN.

![Danh sách máy: thẻ tóm tắt, bộ lọc, bản vá bảo mật và cảnh báo của từng máy](docs/screenshots/machines.png)

## Có gì mới

### 0.4.0: Cảnh báo CPU cao, hiểu máy của lập trình viên

![Cảnh báo CPU cao: tiến trình đào coin chạy từ /tmp, bản build không ai ngồi máy, lần biên dịch chỉ ghi nhận](docs/screenshots/alerts.png)

- **Chỉ đúng tiến trình, không chỉ một con số.** Khi một tiến trình chiếm trên 70% CPU toàn máy suốt 10 phút, hoặc cả máy trên 90% suốt 15 phút, fleet-manager mở cảnh báo kèm tên tiến trình, đường dẫn, người chạy, CPU trung bình và đỉnh.
- **Bắt phần mềm đào coin, mã độc.** Tiến trình chạy từ `/tmp` hay thư mục ẩn, có file chạy đã bị xóa, mang tên giống phần mềm đào coin hoặc mượn tên luồng nhân bị đánh dấu **Đáng ngờ** chỉ sau 5 phút, luôn luôn.
- **Không báo nhầm khi người ta đang làm việc.** Build, Docker, chạy test trên máy lập trình chỉ được **ghi nhận** khi người dùng đang ngồi máy. Cảnh báo chỉ **cần chú ý** khi không ai dùng máy hoặc tải kéo dài quá một giờ.
- **Một nút Cho phép** cho phần mềm nặng quen thuộc, trên mọi máy hoặc theo tag. Trang chi tiết máy hiện năm tiến trình ngốn CPU nhất.

### 0.3.0: Tự vá bảo mật khi không ai dùng máy

![Vá khi máy rảnh: chính sách theo tag với thời gian rảnh, ngưỡng CPU và khung giờ](docs/screenshots/auto-update.png)

- **Vá mà không làm phiền ai.** Bản vá bảo mật tự cài khi không ai thao tác (hoặc đã khóa màn hình) 15 phút và CPU thấp. Trạng thái rảnh đọc từ systemd-logind nên tính cả phiên desktop, TTY và SSH.
- **Nhẹ nhàng với máy.** `apt` chạy ở độ ưu tiên CPU và đĩa thấp nhất (`nice`/`ionice`), chỉ cài bản vá bảo mật, mỗi lần chạy đều có trong lịch sử lệnh.
- **Theo luật của bạn.** Chọn mọi máy, một tag hoặc một máy; chỉnh thời gian rảnh, ngưỡng CPU, và có thể giới hạn trong buổi tối hoặc giờ nghỉ trưa.
- **Không vá chồng chéo.** Trang cảnh báo những máy vẫn bật `unattended-upgrades` của Ubuntu theo timer riêng.

Chi tiết và cách nâng cấp có trong [CHANGELOG.md](CHANGELOG.md).

## Có phải thứ bạn đang tìm?

fleet-manager dành cho bạn nếu:

- Bạn là IT của một công ty nhỏ hoặc vừa, quản lý **một dàn máy Ubuntu** (máy kế toán, kho, lễ tân, phòng lab…).
- Bạn đang phải SSH vào từng máy để chạy `apt upgrade`, hoặc không chắc máy nào đã vá lỗ hổng mới nhất.
- Bạn muốn biết ngay **máy nào cần chú ý**: thiếu bản vá bảo mật, chờ khởi động lại, sắp đầy đĩa, hay mất liên lạc nhiều ngày.
- Bạn cần cho người khác xem tình trạng máy mà **không giao quyền root** hay quyền chạy lệnh.
- Bạn muốn một công cụ **cài trong 10 phút**, chạy bằng Docker Compose, dữ liệu nằm gọn trong một file SQLite.

Không hợp nếu bạn cần điều khiển màn hình từ xa, quản lý Windows/macOS, biểu đồ hiệu năng dài hạn, đăng nhập bằng LDAP/AD, hoặc chạy script tùy ý trên máy trạm (cố ý không có, xem [Bảo mật](#bảo-mật)).

## Bạn làm được gì

### Nhìn toàn cảnh trong một trang

- Trạng thái **online/offline** theo thời gian thực (heartbeat 30 giây, trang tự cập nhật qua SSE, không cần F5).
- Thẻ đếm nhanh: tổng số máy, online, có bản vá bảo mật, cần khởi động lại, **cần chú ý**. Bấm vào thẻ là lọc.
- Lọc theo tên, IP, trạng thái, tag (phòng ban, tầng, chi nhánh…), việc cần làm. Xuất danh sách ra **CSV**.

### Biết rõ từng máy

![Chi tiết một máy: phần cứng, hệ điều hành, tình trạng hiện tại và các nút điều khiển](docs/screenshots/detail.png)

- Phần cứng (hãng, model, serial, BIOS, CPU, RAM), hệ điều hành, kernel, card mạng.
- CPU, RAM, đĩa, uptime, ai đang đăng nhập.
- Danh sách **bản cập nhật đang chờ**, đánh dấu riêng bản vá bảo mật.
- Toàn bộ phần mềm đã cài (deb và snap). Trang **Phần mềm** tìm ngược lại: máy nào đang cài `anydesk`, máy nào còn Chrome bản cũ, và xuất kết quả ra CSV.

### Ra lệnh, từng máy hoặc hàng loạt

- Bốn thao tác: **Làm mới**, **Cập nhật** (chỉ bản vá bảo mật hoặc tất cả, kể cả snap), **Khởi động lại**, **Tắt máy**.
- Hẹn chờ 0–30 phút và gửi **lời nhắn hiện trên màn hình** người đang dùng máy ("Hãy lưu công việc…").
- Chọn nhiều máy ở danh sách để làm cùng lúc. Thao tác nguy hiểm luôn có bước xác nhận lần hai.
- Máy đang tắt? Lệnh **xếp hàng chờ** và chạy khi máy bật lại, trong hạn chót. Lệnh chưa chạy thì hủy được.

### Tự động hóa bảo trì

![Lịch bảo trì: vá bảo mật tối thứ Sáu, tắt máy kho cuối ngày](docs/screenshots/schedules.png)

- **Lịch bảo trì** theo tuần: "vá bảo mật mọi máy 19:00 thứ Sáu", "tắt máy kho HCM 18:30 thứ Hai đến thứ Sáu".
- **Cảnh báo CPU cao**: một tiến trình chiếm trên 70% CPU toàn máy suốt 10 phút, hoặc cả máy trên 90% suốt 15 phút, sinh cảnh báo kèm tên tiến trình. Tiến trình chạy từ `/tmp`, thư mục ẩn, file đã bị xóa hoặc mang tên giống phần mềm đào coin được đánh dấu đáng ngờ. Máy lập trình không bị báo nhầm khi đang làm việc: chỉ cần chú ý khi không ai ngồi máy hoặc tải kéo dài quá một giờ; trình biên dịch, runtime và Docker quen thuộc chỉ được ghi nhận. Phần mềm nặng khác có thể cho phép theo tag.
- **Vá khi máy rảnh**: chọn mọi máy, một tag hoặc một máy; bản vá bảo mật tự cài khi không ai thao tác (hoặc đã khóa màn hình) 15 phút và CPU thấp, chạy ở độ ưu tiên CPU và đĩa thấp nhất. Có thể giới hạn trong khung giờ, ví dụ buổi tối hoặc giờ nghỉ trưa.
- Agent **tự cập nhật** khi có bản mới, chỉ nhận gói có chữ ký ed25519 hợp lệ. Khóa ký giữ ngoại tuyến, không nằm trên server.

### Kiểm soát và truy vết

![Lịch sử lệnh: ai ra lệnh gì, cho máy nào, kết quả và log](docs/screenshots/history.png)

- **Lịch sử lệnh** kèm mã thoát và log của từng lần chạy; lọc theo người, lệnh, trạng thái, ngày.
- **Audit log** ghi mọi thao tác của admin (chỉ thêm, không sửa, không xóa), có lọc và phân trang.
- Hai vai trò: `admin` ra lệnh và quản lý người dùng, `viewer` chỉ xem.
- **Thu hồi máy** khi máy hỏng hoặc thanh lý: chứng chỉ bị vô hiệu ngay.

## Cách hoạt động

```
 Trình duyệt admin ──HTTPS :443──►┌──────────── fm-server ────────────┐
                                  │  Web UI (mật khẩu + TOTP, SSE)    │
                                  │  Gateway agent (mTLS, presence)   │◄── WebSocket mTLS :8443 ── fm-agent (LAN)
                                  │  SQLite fm.db                     │◄── WebSocket mTLS :8443 ── fm-agent (VPN)
                                  └───────────────────────────────────┘
```

- **`fm-server`**: một binary chứa web UI, cổng cho agent và SQLite nhúng. Chạy trong Docker Compose; cần khoảng 1 vCPU, 512 MB RAM, 5 GB đĩa.
- **`fm-agent`**: một binary tĩnh cài bằng gói `.deb`, chạy bằng systemd, dùng dưới 20 MB RAM. Agent **tự kết nối ra** server, nên máy trạm không phải mở cổng nào và vẫn quản lý được khi nằm sau NAT/VPN.

## Bắt đầu nhanh

**1. Dựng server** (máy có Docker, LAN và VPN đều tới được):

```bash
git clone https://github.com/buihuynhhung/linux-manager && cd linux-manager/deploy
echo 'FM_SERVER_NAMES=fm.congty.local,10.8.0.1' > .env   # tên/IP mà agent và trình duyệt dùng
docker compose up -d --build
docker compose logs fm-server | grep temporary_password  # mật khẩu tạm của admin
docker compose cp fm-server:/data/ca/web-ca.crt .       # import vào trình duyệt
```

Không muốn build thì chạy image dựng sẵn: `echo 'FM_IMAGE=ghcr.io/buihuynhhung/linux-manager:0.4.0' >> .env && docker compose pull && docker compose up -d`. Gói, binary và checksum của từng phiên bản có ở trang [Releases](https://github.com/buihuynhhung/linux-manager/releases); thay đổi ghi trong [CHANGELOG.md](CHANGELOG.md).

Mở `https://fm.congty.local`, đăng nhập bằng `admin` và mật khẩu tạm, đặt mật khẩu mới, quét mã TOTP.

**2. Thêm máy**: vào trang **Cài agent** để lấy token và lệnh cài đúng cho server của bạn, rồi chạy trên máy Ubuntu:

```bash
curl -fk -o fm-agent.deb https://fm.congty.local:8443/download/fm-agent.deb
echo "<sha256 trên trang Cài agent>  fm-agent.deb" | sha256sum -c
sudo dpkg -i fm-agent.deb
sudo fm-agent enroll --server fm.congty.local:8443 --token <token>
sudo systemctl start fm-agent
```

Vài giây sau máy hiện trên trang danh sách, kèm đầy đủ phần cứng, phần mềm và bản cập nhật đang chờ.

Build từ mã nguồn, tự cập nhật agent, người dùng, backup và biến môi trường: xem [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Bảo mật

Một công cụ ra lệnh được cho mọi máy là mục tiêu hấp dẫn, nên fleet-manager được thiết kế để hỏng ít nhất có thể:

- **Không có đường chạy lệnh tùy ý.** Agent chỉ biết đúng 4 thao tác cố định; mọi tham số từ mạng được kiểm tra kiểu và phạm vi. Kể cả khi server bị chiếm, kẻ tấn công cũng không chạy được shell trên máy trạm.
- **mTLS hai chiều** (TLS 1.3) giữa agent và server, CA nội bộ tự sinh. Khóa riêng của máy sinh ngay trên máy và không bao giờ rời máy; đăng ký bằng token dùng một lần, hết hạn sau 24 giờ.
- **Đăng nhập mật khẩu (argon2id) + TOTP bắt buộc**, cookie `__Host-` `HttpOnly`/`Secure`/`SameSite=Strict`, CSP không cho script inline, chống dò mật khẩu.
- **Gói agent có chữ ký** ed25519 cho tự cập nhật; khóa ký giữ ngoại tuyến.
- Container chạy user không phải root, filesystem chỉ đọc trừ volume dữ liệu.

Chỉ mở cổng 443 và 8443 cho LAN và dải VPN, không mở ra internet. Thư mục CA phải sao lưu riêng, mã hóa và cất ngoại tuyến (xem [OPERATIONS.md](docs/OPERATIONS.md#backup)).

Phát hiện lỗ hổng bảo mật? Hãy báo kín qua GitHub, xem [SECURITY.md](SECURITY.md).

## Công nghệ

Rust (edition 2024) · axum · tokio · rustls · sqlx + SQLite (WAL) · askama + htmx (không Node, không bundler) · Docker Compose · systemd.

| Thư mục | Nội dung |
| --- | --- |
| `crates/fm-proto` | Kiểu tin nhắn agent ↔ server, kiểm tra phạm vi ngay khi deserialize |
| `crates/fm-agent` | Agent: đăng ký, kết nối, heartbeat, inventory, thực thi lệnh |
| `crates/fm-server` | Server: CA, gateway, presence, hàng đợi lệnh, lịch, vá khi rảnh, cảnh báo CPU, web UI, migration |
| `deploy` | Dockerfile, docker-compose, unit systemd, script backup |
| `docs` | [Thiết kế](docs/DESIGN.md), [vận hành](docs/OPERATIONS.md), các bước phát triển |

## Phát triển

Mọi đóng góp đều được hoan nghênh, bắt đầu từ [CONTRIBUTING.md](CONTRIBUTING.md) (tiếng Anh). Quy ước làm việc ở [CLAUDE.md](CLAUDE.md), thiết kế ở [docs/DESIGN.md](docs/DESIGN.md). Chạy thử cục bộ ở [OPERATIONS.md](docs/OPERATIONS.md#chạy-thử-khi-phát-triển). Trước mỗi commit:

```bash
cargo xtask dev-db        # DB mẫu cho sqlx::query!, chạy một lần sau khi clone hoặc thêm migration
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Giấy phép

Phát hành theo giấy phép MIT, xem [LICENSE](LICENSE).

<sub>Ảnh chụp màn hình dùng dữ liệu mẫu.</sub>
