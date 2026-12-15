# Prompt cho Claude Code theo từng bước

Mỗi lần chỉ dán một prompt. Bật chế độ Plan (Shift+Tab) cho bước đầu của mỗi giai đoạn để Claude lập kế hoạch trước. Xong mỗi bước: xem diff, chạy thử, commit, rồi mới sang bước sau.

---

## Giai đoạn 1 – Nhìn thấy

### Bước 1.1 – Khung workspace và giao thức

```
Đọc CLAUDE.md và docs/DESIGN.md. Dựng workspace Cargo với 3 crate fm-proto, fm-agent, fm-server theo cấu trúc trong CLAUDE.md.
Trong fm-proto, định nghĩa các tin nhắn ở mục "Giao thức agent – server": hello, heartbeat, inventory, cmd_ack, cmd_result, welcome, command.
Dùng enum có tag `type` và trường `v`. Viết test serialize/deserialize round-trip cho từng loại và test từ chối tham số sai phạm vi (delay_min > 30, mode không hợp lệ).
Chưa viết network hay DB.
```

### Bước 1.2 – CA nội bộ và đăng ký máy

```
Làm phần "Đăng ký máy (enrollment)" trong docs/DESIGN.md.
Server: lần chạy đầu tạo CA nội bộ và chứng chỉ server trong /data/ca; API tạo enroll token (dùng một lần, hết hạn 24 giờ, lưu hash); endpoint nhận CSR kèm token và trả chứng chỉ client hạn 1 năm.
Agent: lệnh `fm-agent enroll --server <host:port> --token <token>` tự sinh khóa ed25519, gửi CSR, lưu chứng chỉ và CA server vào /etc/fm-agent/, ghi config.toml.
Đề xuất crate cho CSR/ký chứng chỉ (ví dụ rcgen) và hỏi tôi trước khi thêm.
Viết test cho: token dùng hai lần bị từ chối, token hết hạn bị từ chối.
```

### Bước 1.3 – Kết nối mTLS, heartbeat, online/offline

```
Làm gateway agent ở cổng 8443 với mTLS (rustls, TLS 1.3), xác định máy theo fingerprint chứng chỉ client.
Agent: giữ WebSocket, gửi hello rồi heartbeat mỗi 30 giây, tự kết nối lại với backoff 1, 2, 4... tối đa 60 giây.
Server: bộ quản lý presence — có kết nối là online, quá 90 giây không heartbeat thì offline và đóng kết nối; cập nhật machines.last_seen, machines.online và machine_state.
Tạo migration sqlx cho các bảng machines, machine_state, enroll_tokens.
Viết test cho logic timeout presence bằng thời gian giả (tokio::time::pause).
```

### Bước 1.4 – Thu thập inventory

```
Làm phần thu thập inventory của agent theo bảng nguồn dữ liệu trong docs/DESIGN.md: dmi, os-release, kernel, mạng, gói deb (tự parse /var/lib/dpkg/status, không gọi dpkg-query), gói snap qua /run/snapd.socket, bản cập nhật đang chờ, /var/run/reboot-required.
Tính hash inventory, chỉ gửi khi hash thay đổi; chạy khi khởi động, mỗi 6 giờ và khi nhận lệnh refresh.
Server lưu vào bảng inventory và packages (thay cả bộ khi đổi).
Mỗi nguồn dữ liệu nằm sau một trait để test bằng file mẫu; thêm file mẫu dpkg status vào tests/fixtures.
```

### Bước 1.5 – Đăng nhập và web UI đọc

```
Làm trang quản lý ở cổng 443: đăng nhập bằng mật khẩu argon2id + TOTP, session cookie HttpOnly/Secure/SameSite=Strict hết hạn 8 giờ, tài khoản admin đầu tiên tạo lúc chạy lần đầu (mật khẩu tạm in ra log).
Hai màn hình: danh sách máy (tên, online/offline, lần cuối liên lạc, Ubuntu, số bản cập nhật, cần khởi động lại) và chi tiết máy (phần cứng, OS, mạng, danh sách phần mềm có ô tìm kiếm).
askama + htmx, nhúng static bằng rust-embed. Dùng SSE để cập nhật trạng thái online/offline không cần tải lại trang.
Chưa làm nút điều khiển.
```

### Bước 1.6 – Đóng gói để chạy thử

```
Viết deploy/Dockerfile.server (multi-stage, build musl, image cuối chạy user không phải root, filesystem read-only trừ /data), deploy/docker-compose.yml (cổng 443 và 8443, volume /data, healthcheck /healthz), và deploy/fm-agent.service.
Thêm cấu hình cargo-deb để đóng gói fm-agent thành .deb.
Viết README ngắn: cách build, chạy server bằng compose, cài agent và enroll một máy.
```

Kiểm tra giai đoạn 1: thấy đúng trạng thái và inventory của 2–3 máy thử; rút VPN thì máy chuyển offline trong vòng 90 giây.

---

## Giai đoạn 2 – Điều khiển

### Bước 2.1 – Hàng đợi lệnh

```
Làm hàng đợi lệnh theo docs/DESIGN.md: bảng commands, trạng thái pending → sent → running → done/failed/expired, hạn chót mặc định (reboot/shutdown 15 phút, update 24 giờ).
Lệnh tạo ra được ghi DB trước rồi mới gửi; máy offline thì chờ và gửi khi kết nối lại; quá hạn thì expired.
Agent ghi cmd_id đã chạy vào /var/lib/fm-agent/done.log để không chạy lặp.
Viết test cho: lệnh gửi lại không chạy lần hai, lệnh quá hạn bị bỏ, lệnh chờ được gửi khi máy online lại.
```

### Bước 2.2 – Các action trên agent

```
Làm 4 action: refresh, update, reboot, shutdown theo mục "Luồng chức năng chính".
update: chờ khóa dpkg tối đa 10 phút, apt-get update, dist-upgrade noninteractive với --force-confold (hoặc unattended-upgrade khi mode=security), snap refresh, rồi thu lại inventory; chạy `dpkg --configure -a` nếu lần trước bị ngắt.
reboot/shutdown: gửi notify-send tới phiên desktop của người đang đăng nhập, chờ delay_min, gửi cmd_result trước rồi mới gọi systemctl.
Mọi lệnh hệ thống đi qua một trait; test dùng bản giả, không chạy thật.
Giới hạn log trả về 64 KB.
```

### Bước 2.3 – Nút điều khiển, xác nhận và audit

```
Thêm vào trang chi tiết máy các nút Làm mới / Cập nhật (security hoặc all) / Restart / Shutdown.
Restart và Shutdown có hộp chọn thời gian chờ 0–30 phút, lời nhắn, và bước xác nhận lần hai.
Tạo bảng audit_log (chỉ thêm) và màn hình Lịch sử: ai, lệnh gì, máy nào, lúc nào, kết quả, xem được log.
```

Kiểm tra giai đoạn 2: cập nhật và restart thành công trên máy thử, kể cả lệnh tạo lúc máy offline rồi chạy khi máy online lại.

---

## Giai đoạn 3 – Vận hành

### Bước 3.1 – Thao tác hàng loạt, tag, tìm theo phần mềm

```
Thêm tag cho máy (phòng ban, vị trí), bộ lọc theo trạng thái và tag ở danh sách máy, chọn nhiều máy để gửi cùng một lệnh (có xác nhận lần hai), và trang tìm máy theo tên phần mềm dùng index packages(name).
```

### Bước 3.2 – Vai trò viewer và backup

```
Thêm vai trò viewer (chỉ xem) và trang quản lý người dùng cho admin.
Viết script backup: sqlite3 .backup mỗi đêm giữ 14 bản, cộng hướng dẫn backup riêng thư mục CA; ghi vào README.
```

### Bước 3.3 – Tự cập nhật agent

```
Làm tự cập nhật agent: server phát gói .deb mới kèm chữ ký; agent tải về, kiểm tra chữ ký bằng khóa công khai cài sẵn, rồi tự cài và khởi động lại.
Đề xuất cách ký (ví dụ minisign/ed25519) và hỏi tôi trước khi làm.
```

Kiểm tra giai đoạn 3: triển khai lên toàn bộ máy Ubuntu của công ty.
