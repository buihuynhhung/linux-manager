# Thiết kế hệ thống quản lý máy Ubuntu bằng Rust

> Bản Markdown của tài liệu thiết kế, xuất ngày 2026-12-15. Bản gốc trên Claude Docs có thể đã được cập nhật sau ngày này.

## Mục tiêu và phạm vi

Tự xây một hệ thống quản lý máy Ubuntu bằng Rust cho dưới 50 máy trạm. Có hai thành phần: một server chạy dưới dạng một binary duy nhất, và một agent cài trên mỗi máy. Không phụ thuộc Landscape, Ubuntu Pro hay Fleet.

Chức năng của bản đầu tiên:

- Xem máy nào online, máy nào offline, và lần cuối máy liên lạc là lúc nào.
- Xem cấu hình phần cứng và hệ điều hành của từng máy.
- Xem danh sách phần mềm đã cài (gói deb và snap).
- Biết máy nào có bản cập nhật đang chờ hoặc cần khởi động lại, rồi bấm để cập nhật.
- Restart hoặc shutdown máy từ trang quản lý.

Tiêu chí thiết kế:

- **Gọn**: server và agent đều là binary tĩnh. Server không cần DB riêng hay web server riêng.
- **Nhanh**: thông tin trạng thái lên giao diện trong vài giây; lệnh tới máy ngay khi máy đang online.
- **Hiệu quả**: agent dùng dưới 20 MB RAM và gần như không tốn CPU khi rảnh.

Ngoài phạm vi bản đầu: điều khiển màn hình từ xa, giám sát hiệu năng dài hạn bằng biểu đồ, và các hệ điều hành khác Ubuntu.

## Kiến trúc tổng quan

Agent tự kết nối ra server; server không bao giờ gọi vào máy trạm.

```
                    +-------------------- fm-server (1 binary, Docker Compose) ----+
 +-----------+ HTTPS|  +--------------------------------------------+              |
 |  Admin    |------+->|  Web UI + API · cổng 443                   |              |
 |trình duyệt|      |  |  đăng nhập + TOTP, đẩy cập nhật qua SSE    |              |
 +-----------+      |  +--------------------------------------------+              |
                    |                     | lệnh                                   |
                    |                     v                                        |
                    |  +--------------------------------------------+   WebSocket  |   +----------------+
                    |  |  Agent gateway · cổng 8443                 |<--- mTLS ----+---| Máy trong LAN  |
                    |  |  mTLS, presence, hàng đợi lệnh             |<--- mTLS ----+-+ | fm-agent       |
                    |  +--------------------------------------------+              | | +----------------+
                    |                     | ghi trạng thái                         | | +----------------+
                    |                     v                                        | +-| Máy ở xa       |
                    |  +--------------------------------------------+              |   | fm-agent, VPN  |
                    |  |  SQLite · fm.db                            |              |   +----------------+
                    |  |  máy, inventory, gói, lệnh, audit          |              |
                    |  +--------------------------------------------+              |
                    +--------------------------------------------------------------+
                                                         Máy trạm không mở port nào
```

Server là một binary chứa web UI, gateway cho agent và SQLite. Mọi agent, kể cả trên máy ở xa nối qua VPN, tự mở kết nối mTLS ra cổng 8443. Admin chỉ thao tác qua trang web ở cổng 443.

## Agent (`fm-agent`)

Agent là một binary Rust duy nhất, chạy dưới dạng service systemd với quyền root, và tự mở kết nối ra server. Server không bao giờ chủ động kết nối vào máy, nên máy trạm không cần mở port nào.

Agent làm năm việc:

1. **Giữ kết nối**: một WebSocket qua TLS tới server. Mất kết nối, ví dụ khi máy rớt VPN, thì agent thử lại sau 1, 2, 4… giây, tối đa 60 giây. Server không tự gửi gì định kỳ, nên mỗi heartbeat agent gửi kèm một WebSocket ping (server tự đáp pong); quá 3 chu kỳ heartbeat không nhận được khung nào thì agent coi kết nối đã chết (VPN rớt im lặng) và nối lại ngay, không chờ TCP báo lỗi.
2. **Heartbeat**: mỗi 30 giây gửi tải CPU, RAM, dung lượng đĩa, uptime, IP, tên người đang đăng nhập và người dùng có đang thao tác không (`user_activity`). Đĩa báo mỗi thiết bị một lần, lấy điểm mount ngắn nhất (bỏ bind mount như `/var/snap/...` trùng với `/`).
3. **Thu thập inventory** khi khởi động và mỗi 6 giờ, hoặc khi server yêu cầu: phần cứng, hệ điều hành, gói deb và snap, bản cập nhật đang chờ, có cần khởi động lại không. Agent chỉ gửi khi dữ liệu thay đổi so với lần trước (so bằng hash).
4. **Thực thi lệnh** nằm trong danh sách cố định: `refresh`, `update`, `reboot`, `shutdown`. Agent không chạy shell tùy ý.
5. **Báo kết quả**: trả về trạng thái, mã thoát, và tối đa 64 KB log của mỗi lệnh.

| Dữ liệu | Nguồn trên máy | Crate / cách đọc |
| --- | --- | --- |
| CPU, RAM, đĩa, uptime | `/proc`, `statvfs` | `sysinfo` |
| Hãng, model, serial, BIOS | `/sys/class/dmi/id/*` | đọc file trực tiếp; giá trị giữ chỗ (ví dụ "To Be Filled By O.E.M.") coi như không có |
| CPU, RAM tổng (cho inventory) | `/proc/cpuinfo`, `/proc/meminfo` | đọc file trực tiếp |
| Hệ điều hành, kernel | `/etc/os-release`, `/proc/sys/kernel/osrelease` | tự parse, không thêm crate |
| Mạng (IP, MAC) | netlink | `sysinfo` |
| Gói deb | `/var/lib/dpkg/status` | tự parse, không gọi tiến trình con; chỉ tính gói có trạng thái `installed`, gói multiarch ghi `tên:kiến-trúc` |
| Gói snap | `/run/snapd.socket` (REST, `GET /v2/snaps`) | `hyper` qua Unix socket; không có socket thì coi như không có snap |
| Bản cập nhật đang chờ | `apt list --upgradable` | tiến trình con với `LC_ALL=C`. Không chạy `apt-get update` (dựa vào timer `apt-daily` có sẵn của Ubuntu) để không tranh khóa apt; bản vá bảo mật là bản có nguồn đuôi `-security` |
| Cần khởi động lại | `/var/run/reboot-required` | kiểm tra file tồn tại |
| Người đang đăng nhập | `/var/run/utmp` | tự parse bản ghi `USER_PROCESS` (bố cục glibc 384 byte), không thêm crate |
| Người dùng có thao tác không | systemd-logind | `loginctl list-sessions` rồi `loginctl show-session -p Id,Class,State,IdleHint,IdleSinceHint,LockedHint` (tiến trình con, tham số cố định, mã phiên chỉ nhận chữ và số) mỗi 30 giây trong task riêng. Chỉ tính phiên lớp `user` chưa `closing`. Phiên rảnh khi `IdleHint=yes` (GNOME đặt sau thời gian "Blank screen"; tty/ssh do logind tính theo lần gõ cuối) hoặc màn hình khóa (`LockedHint=yes`, tính từ lúc agent thấy khóa lần đầu). Không có phiên: `no_session`; có phiên không rảnh: `active`; mọi phiên rảnh: `idle` với số giây của phiên rảnh ngắn nhất. Không đọc được logind thì bỏ trường |
| unattended-upgrades có bật không | `/var/lib/dpkg/status`, `/etc/apt/apt.conf.d/10periodic`, `20auto-upgrades` | gói `unattended-upgrades` đã cài và giá trị cuối của `APT::Periodic::Unattended-Upgrade` khác `"0"`; gửi trong inventory (`auto_upgrades`) |

Mỗi nguồn nằm sau một trait (`Files`, `NetworkSource`, `SnapSource`, `UpdateSource`, `SessionSource`) để test bằng file mẫu trong `crates/fm-agent/tests/fixtures`. Thu thập lỗi (ví dụ `apt list` thất bại) thì giữ bản cũ và thử lại sau 10 phút thay vì 6 giờ.

Các crate chính: `tokio` (async runtime), `tokio-tungstenite` + `rustls` (WebSocket qua TLS), `serde` + `serde_json` (đóng gói tin nhắn), `sysinfo`, `tracing` (ghi log ra journald).

Cấu hình nằm ở `/etc/fm-agent/config.toml`, chỉ gồm địa chỉ server và đường dẫn chứng chỉ. Service chạy bằng `fm-agent run` (đọc file cấu hình đó; `--config` để chỉ file khác). Binary build cho `x86_64-unknown-linux-musl` để chạy được trên mọi bản Ubuntu mà không phụ thuộc phiên bản glibc.

## Server và Web UI (`fm-server`)

Server là một binary Rust duy nhất, chứa cả API, web UI và SQLite. Server mở hai cổng, tách riêng để firewall và chứng chỉ quản lý độc lập:

| Cổng | Dành cho | Xác thực |
| --- | --- | --- |
| 8443 | Agent kết nối WebSocket vào; máy mới gọi `POST /enroll` | mTLS: mỗi máy có chứng chỉ client riêng. Riêng `/enroll` nhận kết nối chưa có chứng chỉ client và xác thực bằng token |
| 443 | Admin mở trang quản lý | Đăng nhập (tài khoản + mật khẩu + TOTP). Chứng chỉ TLS ký bởi CA web riêng (ECDSA P-256), hoặc chứng chỉ của công ty |

Các thành phần bên trong:

- **Gateway agent**: nhận WebSocket, xác định máy theo chứng chỉ client, và giữ danh sách các kết nối đang mở trong RAM.
- **Bộ quản lý presence**: máy đang có kết nối thì online. Quá 90 giây không có heartbeat thì đánh dấu offline và đóng kết nối. Chi tiết:
  - Agent mở WebSocket ở `wss://<server>:8443/agent`. Kết nối phải có chứng chỉ client (không có thì trả 401), và fingerprint phải có trong `machines` (đã thu hồi thì trả 403).
  - Agent phải gửi `hello` trong 10 giây; server đáp `welcome` rồi mới đánh dấu online và cập nhật `hostname`, `agent_version`, `last_seen`.
  - Chỉ `heartbeat` mới đặt lại đồng hồ 90 giây; mỗi heartbeat ghi đè `machine_state` và cập nhật `last_seen`.
  - Mỗi máy giữ tối đa một kết nối. Kết nối mới (ví dụ nối lại sau khi rớt VPN) đẩy kết nối cũ ra; kết nối cũ đóng mà không đánh dấu offline.
  - Khung sai giao thức, sai phiên bản hoặc tham số ngoài phạm vi thì đóng kết nối. Mỗi khung tối đa 8 MiB.
  - Khi server khởi động, mọi máy được đặt về offline vì chưa có kết nối nào.
- **Hàng đợi lệnh**: lệnh admin tạo ra được ghi vào SQLite trước rồi mới gửi xuống máy. Máy đang offline thì lệnh chờ, và được gửi khi máy kết nối lại, trừ khi đã quá hạn. Chi tiết:
  - Tạo lệnh ghi `commands` (trạng thái `pending`) và `audit_log` (`command.create`, kèm `cmd_id`, action, tham số, hạn chót) trong một transaction, rồi báo phiên của máy nếu đang online.
  - Máy vừa nối (sau `welcome`): gửi mọi lệnh `pending` và `sent` còn hạn, và mọi lệnh `running` (kể cả đã quá hạn, để lấy kết quả của lệnh đã chạy). Agent không chạy lặp nhờ `done.log`. Trong phiên, lệnh mới chỉ gửi lệnh `pending`.
  - Lệnh `pending`/`sent` tới hạn chót thì thành `expired` (quét mỗi 30 giây, và kiểm tra lại ngay trước khi gửi); lượt quét phát sự kiện SSE `machine` cho máy có lệnh vừa hết hạn để trang tự cập nhật. Lệnh `running` không bị hết hạn; chờ `cmd_result`.
  - `cmd_ack`/`cmd_result` chỉ cập nhật lệnh của chính máy gửi và chưa có kết quả; tin lặp hoặc lạ bị bỏ qua (ghi log).
  - **Hủy lệnh** (bước B): admin hủy được lệnh còn `pending` (chưa gửi, thường vì máy offline) ở thẻ Lệnh gần đây, `/history` và `/history/{cmd_id}` (POST `/history/{cmd_id}/cancel`, không cần xác nhận vì hủy không tác động máy). `pending` → `cancelled` cùng `command.cancel` trong một transaction; lệnh đã `sent` trở đi trả 409. Lệnh `cancelled` không bao giờ được gửi và không bị lượt quét hết hạn đụng tới. Nếu admin hủy đúng lúc lệnh vừa ghi xuống kết nối (trước khi kịp `sent`), agent vẫn chạy nó: `cmd_ack`/`cmd_result` được nhận cả với lệnh `cancelled` để trạng thái theo sự thật.
- **API cho web**: REST JSON để lấy danh sách máy, chi tiết máy, tạo lệnh và xem lịch sử. Dùng Server-Sent Events để đẩy thay đổi lên trình duyệt ngay, không phải tải lại trang.
- **Web UI**: HTML render phía server, thêm htmx cho phần tương tác. Toàn bộ được nhúng vào binary bằng `rust-embed`, không cần Node khi build hay chạy. htmx là bản 2.0.11 (`static/htmx.min.js`, SHA-256 `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`), tải từ unpkg; cập nhật online/offline dùng `EventSource` trong `static/app.js` (vài chục dòng), không dùng extension SSE của htmx. Giao diện theo chế độ sáng/tối của hệ điều hành (`prefers-color-scheme`, chỉ CSS); menu đánh dấu trang hiện tại và chỉ hiện mục Người dùng cho `admin`; bảng rộng cuộn ngang trên màn hình hẹp.
- **SSE** (`GET /events`): mỗi khi một máy đổi online/offline hoặc có inventory mới, server gửi sự kiện `machine` mang `machine_id`; trang tải lại đúng dòng (hoặc ô trạng thái) đó bằng htmx. Heartbeat không phát sự kiện. Trình duyệt tụt lại quá xa thì nhận `reload`. Luồng tự đóng khi session hết hạn. Cổng 443 hỗ trợ HTTP/2 để nhiều tab mở SSE không hết giới hạn kết nối của HTTP/1.1.

Các màn hình chính:

1. **Danh sách máy**: tên, trạng thái online/offline, lần cuối liên lạc, phiên bản Ubuntu, số bản cập nhật đang chờ, có cần khởi động lại không. Lọc được theo trạng thái và theo tag (phòng ban, vị trí).
2. **Chi tiết máy**: phần cứng, hệ điều hành, mạng, danh sách phần mềm có ô tìm kiếm, và các nút Cập nhật / Restart / Shutdown.
3. **Thao tác hàng loạt**: chọn nhiều máy rồi gửi cùng một lệnh.
4. **Lịch sử**: ai làm gì, lên máy nào, lúc nào, kết quả ra sao.

Chi tiết màn hình điều khiển (bước 2.3):

- Trang chi tiết máy có thẻ **Điều khiển**: nút Làm mới; Cập nhật kèm chọn "chỉ bản vá bảo mật" (`security`) hoặc "tất cả" (`all`); và một form chung cho Restart/Shutdown gồm thời gian chờ (0–30 phút) và lời nhắn (tối đa 500 byte, CRLF của trình duyệt đổi thành LF). Form HTML thường (POST `/machines/{id}/commands`, chuyển về trang máy), không cần JavaScript.
- Restart/Shutdown: lần POST đầu chỉ trả trang xác nhận (tóm tắt thời gian chờ, lời nhắn, cảnh báo nếu máy offline kèm hạn chót); lệnh chỉ được tạo khi POST lại với `confirm=1`. Tham số được kiểm tra lại ở cả hai bước.
- Chỉ tài khoản `admin` được tạo lệnh (`viewer` nhận 403). Máy đã thu hồi trả 404. Tạo lệnh ghi `audit_log` `command.create` với `user_id` của admin.
- Thẻ **Lệnh gần đây** (10 lệnh) trên trang máy tự tải lại qua SSE: server phát sự kiện `machine` khi lệnh được tạo, gửi, ack hoặc có kết quả.
- `/history`: lệnh mới nhất trước, 100 dòng mỗi trang (`page`, tối đa trang 10 000), gồm lúc tạo, người tạo, máy, lệnh, trạng thái, lúc xong, mã thoát. Lọc (bước C) theo `machine=<id>`, `user=<id>`, `action`, `status`, khoảng ngày `from`/`to` (`YYYY-MM-DD`, tính cả ngày `to`, theo múi giờ trình duyệt gửi trong `tz` là phút lệch UTC, -720…840); giá trị lạ bị bỏ qua. `/history/{cmd_id}`: chi tiết và log. `/audit`: 100 mục mỗi trang, lọc theo `user=<id>` hoặc `user=system` (CLI/hệ thống), `action` (chỉ action đã có trong nhật ký) và khoảng ngày như trên.

Chi tiết thao tác vận hành (bước 3.1):

- **Tag**: `machines.tags` là mảng JSON chuỗi. Trang chi tiết máy có ô sửa tag (cách nhau bằng dấu phẩy; POST `/machines/{id}/tags`, chỉ `admin`). Mỗi tag được bỏ khoảng trắng hai đầu và gộp khoảng trắng giữa, tối đa 40 ký tự, không có ký tự điều khiển; tối đa 10 tag mỗi máy; tag trùng (không phân biệt hoa thường) chỉ giữ lần đầu. Ghi `audit_log` `machine.tags` kèm tag cũ và mới.
- **Bộ lọc danh sách máy**: `/?status=online|offline&tag=<tag>&need=security|reboot|attention&q=<chuỗi>&sort=name|seen|updates` (tag khớp đúng, lọc bằng `json_each`; `q` tìm trong tên máy, không phân biệt hoa thường, và IP từ heartbeat, tối đa 100 ký tự; `need` và `q` lọc ở Rust vì dưới 50 máy). Giá trị lạ thì bỏ qua bộ lọc đó. `sort=seen` đưa máy online rồi máy liên lạc gần nhất lên đầu; `sort=updates` đưa máy nhiều bản vá bảo mật lên đầu. Danh sách tag để chọn gom từ mọi máy chưa thu hồi. Dòng tải lại qua SSE mang theo bộ lọc (`/machines/{id}/row?…`) và trả rỗng khi máy không còn khớp. Máy chưa có trong bảng mà vừa khớp bộ lọc thì trang tải lại, trừ khi đang có máy được chọn. Khối thao tác hàng loạt chỉ hiện (nổi ở đáy màn hình, ghi số máy đã chọn) khi đã chọn ít nhất một máy; không có JavaScript thì luôn hiện ở cuối trang.
- **Thẻ tóm tắt và cảnh báo** (bước A): đầu danh sách có thẻ đếm trên mọi máy (không theo bộ lọc): tổng số, online, có bản vá bảo mật, cần khởi động lại, cần chú ý; bấm vào thẻ là lọc. Máy "cần chú ý" khi có bản vá bảo mật, cần khởi động lại, đĩa đầy nhất ≥ 90% (theo heartbeat), agent cũ hơn bản đã ký server đang phát, offline quá 7 ngày, hoặc có cảnh báo CPU đang mở hay chưa ai xem (huy hiệu "CPU cao: xmrig 97% · 40 phút", đỏ khi đáng ngờ); cột Cảnh báo hiện từng lý do. Dòng hiện IP đầu tiên dưới tên máy; "Liên lạc lần cuối" hiện dạng tương đối ("5 phút trước"), giờ đầy đủ ở tooltip.
- **Thao tác hàng loạt**: danh sách máy có ô chọn ở mỗi dòng (và ô chọn tất cả) cùng các nút Làm mới / Cập nhật / Restart / Shutdown như trang máy. POST `/bulk` (`machine=<id>` lặp lại, tối đa 200 máy) luôn trả trang xác nhận trước (danh sách máy, máy nào offline, hạn chót), kể cả với Làm mới và Cập nhật; lệnh chỉ tạo khi POST lại với `confirm=1`, tham số và danh sách máy được kiểm tra lại. Có máy đã thu hồi thì từ chối cả lô. Mọi lệnh của lô được ghi trong một transaction: mỗi máy một dòng `commands` và một `command.create`, cộng một `command.bulk` (action, tham số, danh sách máy, `cmd_id`). Xong thì chuyển tới `/history`.
- **Tìm máy theo phần mềm** (`/software?q=<tên>`, thêm `exact=1` để chỉ lấy đúng tên): tên được bỏ khoảng trắng và đổi chữ thường, so tiền tố bằng khoảng `name >= q AND name < q || U+10FFFF` (đúng tên: `< q || NUL`) để dùng index `packages(name)`; không dùng `LIKE '%…%'` vì không dùng được index. Hiện tối đa 500 dòng (gói, phiên bản, nguồn, máy, trạng thái) và số máy khớp.
- **Xuất CSV** (bước C): `/machines.csv` (cùng tham số lọc và `sort` với danh sách máy; tên máy, trạng thái, liên lạc lần cuối UTC, IP, hệ điều hành, số bản cập nhật, bản vá bảo mật, cần khởi động lại, đĩa đầy nhất, agent cũ, offline lâu, tag) và `/software.csv?q=…&exact=1` (mọi dòng khớp, tối đa 200 000). Cần đăng nhập (cả `viewer`). UTF-8 có BOM, CRLF; ô bắt đầu bằng `=`, `+`, `-`, `@`, tab, CR được thêm `'` để bảng tính không chạy như công thức. Không thêm crate.

Cảnh báo CPU cao bất thường (`/alerts`), để phát hiện sớm chương trình lỗi hoặc máy bị cài phần mềm đào coin mà không báo nhầm khi lập trình viên build, chạy Docker hay test (máy chủ yếu dùng để lập trình):

- **Khi nào mở** (hằng số trong `cpualert.rs`, Henry chốt 2026-12-19): một tiến trình (cùng pid và tên, theo `heartbeat.top_procs`) trên 70% CPU toàn máy liên tục 10 phút mở cảnh báo `process`; CPU toàn máy trên 90% liên tục 15 phút mở cảnh báo `total`, quy cho tiến trình đứng đầu lúc đó, trừ khi máy đã có cảnh báo `process` đang mở; tiến trình đáng ngờ trên 50% liên tục 5 phút mở cảnh báo `process` ngay. Agent cũ không gửi `top_procs` vẫn có cảnh báo `total` (không có tên tiến trình). Liên tục nghĩa là mọi heartbeat đều vượt ngưỡng và cách nhau không quá 90 giây; máy nối lại hoặc server khởi động lại thì đếm lại từ đầu (bộ đếm trong RAM, `cpualert::Watch`).
- **Mức** (cột `level`, chốt 2026-12-19): `suspicious` (Đáng ngờ) khi tiến trình đáng ngờ, bất kể người dùng và danh sách được phép. Còn lại: `warn` (Cần chú ý) khi không ai dùng máy theo heartbeat hiện tại (`user_activity` không đăng nhập, hoặc không thao tác/khóa màn hình từ 15 phút; agent cũ có người đăng nhập thì coi là đang dùng), hoặc khi CPU cao đã kéo dài 60 phút dù người dùng đang làm việc; ngược lại `info` (Ghi nhận). Công cụ lập trình quen thuộc luôn `info`. Mỗi heartbeat, cảnh báo đang mở được nâng mức nếu điều kiện đổi (ví dụ người dùng rời máy mà chương trình vẫn chạy); không bao giờ hạ mức.
- **Công cụ lập trình quen thuộc** (danh sách cố định `DEV_TOOLS`): trình biên dịch và linker (cc1, cc1plus, gcc, clang, rustc, ld, mold…), build (make, cmake, ninja, cargo, go), runtime (node, deno, bun, python, python3.x, java, dotnet, php, ruby), Docker (dockerd, containerd, buildkitd), IDE (code, clangd, rust-analyzer, gopls). Chỉ khớp khi file chạy ở chỗ chuẩn: `/usr`, `/opt`, `/snap`, `/nix/store`, thư mục công cụ trong thư mục nhà (`.cargo`, `.rustup`, `.nvm`, `.local/share|bin|lib`, `.sdkman`, `.pyenv`, `.vscode-server`…, `HOME_TOOL_DIRS`) hoặc `.venv/bin`, và không đáng ngờ; miner đổi tên thành `node` chạy từ chỗ khác vẫn bị xét như thường. Agent không báo container (Henry bỏ phần Docker).
- **Đáng ngờ**: file chạy đã bị xóa mà không nằm trong thư mục hệ thống (gói vừa nâng cấp cũng để lại file đã xóa trong `/usr`), chạy từ `/tmp` (trừ `/tmp/go-build…` của `go run`), `/var/tmp`, `/dev/shm`, `/run/user`, từ thư mục hoặc file ẩn (trừ thư mục công cụ trong thư mục nhà, xét phần sau nó, và `.venv`), tên hoặc file chạy giống phần mềm đào coin phổ biến (xmrig, kdevtmpfsi, kinsing…), hoặc mượn tên luồng nhân (kworker…) mà có file chạy. Lý do đầu tiên khớp được lưu cùng cảnh báo.
- **Danh sách được phép**: admin thêm tên tiến trình (1–64 ký tự, không có `/` hay ký tự điều khiển, so không phân biệt hoa thường) cho mọi máy hoặc một tag, hoặc bấm **Cho phép** trên một cảnh báo không đáng ngờ (POST `/alerts/{id}/allow`: thêm tên cho mọi máy, đóng và đánh dấu đã xem cảnh báo). Tiến trình được phép không mở cảnh báo (kể cả `total` quy cho nó), trừ khi đáng ngờ.
- **Kết thúc**: cảnh báo đang mở được cộng số liệu (tổng, số mẫu, đỉnh %CPU) mỗi heartbeat còn vượt ngưỡng (đáng ngờ: trên 50%; còn lại: trên 70%, hoặc 90% với `total`), và tự đóng khi không còn vượt ngưỡng suốt 5 phút (tính từ lần cuối còn cao, hoặc từ đầu phiên theo dõi nếu muộn hơn). Mở, nâng mức hoặc đóng cảnh báo phát sự kiện SSE `machine`.
- **Hiển thị**: máy có cảnh báo mức `warn`/`suspicious` đang mở hoặc chưa ai xem thì "cần chú ý" (huy hiệu "CPU cao: xmrig 97% · 40 phút", đỏ khi đáng ngờ); cảnh báo `info` chỉ nằm ở `/alerts` và trang máy, không cần xem. Trang máy có thẻ **Cảnh báo CPU** (10 cảnh báo gần nhất, tự tải lại qua SSE) và bảng **Tiến trình ngốn CPU** trong thẻ Hiện tại (từ heartbeat gần nhất). `/alerts` (ai đăng nhập cũng xem): 200 cảnh báo, đang mở rồi chưa xem trước, kèm mức; danh sách được phép. Chỉ admin bấm **Đã xem** (POST `/alerts/{id}/ack`, `next=machine` để về trang máy), **Cho phép**, thêm (POST `/alerts/ignores`, `target` rỗng hoặc `tag:<tag>`) và xóa (POST `/alerts/ignores/{id}/delete`) mục được phép; `viewer` nhận 403. Không gửi Telegram/email, không tự diệt tiến trình (agent chỉ có 4 action).
- Audit: `cpu_alert.ack`, `cpu_alert.ignore_add` (cả khi bấm Cho phép), `cpu_alert.ignore_delete`. Mở, nâng mức và đóng cảnh báo ghi log server (`warn`/`info`), lịch sử nằm trong `cpu_alerts`.

Tự cập nhật bản vá bảo mật khi máy rảnh (`/auto-update`):

- Mỗi chính sách gồm tên (tối đa 60 ký tự), phạm vi như lịch bảo trì (mọi máy, một tag hoặc một máy; form gửi `target` rỗng, `tag:<tag>` hoặc `machine:<id>`), thời gian rảnh `idle_min` (5–120 phút, mặc định 15), ngưỡng CPU `cpu_max` (5–90%, mặc định 30) và khung giờ cho phép tùy chọn (`from`/`to` dạng `HH:MM`, để trống cả hai là mọi lúc, `from > to` là qua nửa đêm, theo múi giờ trình duyệt lúc tạo). Lệnh luôn là `update` mode `security` với `low_priority: true`; chính sách không bao giờ restart hay shutdown.
- **Máy rảnh** khi: heartbeat cuối cách dưới 90 giây; người dùng không thao tác (hoặc khóa màn hình) ít nhất `idle_min` phút, hoặc không ai đăng nhập; và mọi heartbeat trong `idle_min` phút vừa qua có CPU dưới `cpu_max`, với điều kiện đã có heartbeat từ trước đầu khoảng đó trong phiên kết nối hiện tại. Agent cũ không gửi `user_activity` thì chỉ rảnh khi `logged_users` rỗng. Server giữ heartbeat của máy online trong RAM (`idle::ActivityLog`, tối đa 125 phút mỗi máy), xóa khi máy online lại hoặc offline, nên server khởi động lại hay máy nối lại thì đếm lại từ đầu.
- Server xét mỗi 60 giây: với từng chính sách đang bật (người tạo còn là `admin`, đang trong khung giờ), các máy online, chưa thu hồi, trong phạm vi, có `security_updates > 0` và không có lệnh `update` nào đang `pending`/`sent`/`running` hay tạo trong 6 giờ qua (kể cả lệnh bấm tay; tránh lặp lại lệnh lỗi). Máy rảnh thì tạo lệnh nhân danh người tạo chính sách, hạn chót 15 phút (máy rảnh lúc này chưa chắc còn rảnh sau đó), cùng `command.create` và `autoupdate.run` (hệ thống; chính sách, `cmd_id`, ngưỡng) trong một transaction. Mỗi máy tối đa một lệnh mỗi lượt dù khớp nhiều chính sách.
- Trang `/auto-update`: ai đăng nhập cũng xem được danh sách chính sách (phạm vi, điều kiện, khung giờ, người tạo, cảnh báo khi người tạo không còn là admin, bật/tắt) và bảng máy trong phạm vi của chính sách đang bật (online, số bản vá bảo mật, mức hoạt động của người dùng, số phút đã rảnh theo ngưỡng CPU, lần tự cập nhật gần nhất và trạng thái), kèm cảnh báo máy đang bật `unattended-upgrades` (vẫn tự cài theo timer `apt-daily-upgrade`, kể cả khi người dùng đang làm việc). Chỉ `admin` tạo (luôn qua trang xác nhận, chỉ tạo khi POST lại với `confirm=1`, form kiểm tra lại ở cả hai bước), bật/tắt (POST `/auto-update/{id}/toggle`) và xóa (POST `/auto-update/{id}/delete`); `viewer` gửi thẳng POST nhận 403. Trang chi tiết máy hiện thêm dòng **Hoạt động** ("Đang dùng máy", "Không thao tác 20 phút", "Không ai đăng nhập").
- Audit: `autoupdate.create` (toàn bộ tham số), `autoupdate.toggle`, `autoupdate.delete`, `autoupdate.run`.

Lịch bảo trì (`/schedules`):

- Mỗi lịch gồm tên (tối đa 60 ký tự), một lệnh trong 4 action cố định với tham số như khi bấm tay (kiểm tra bằng cùng một hàm), phạm vi (mọi máy chưa thu hồi, các máy có một tag khớp đúng bằng `json_each`, hoặc đúng một máy; form gửi `target` là rỗng, `tag:<tag>` hoặc `machine:<id>`, máy phải chưa thu hồi ở cả hai bước; máy bị thu hồi sau đó thì lần chạy không tạo lệnh), các ngày trong tuần và giờ chạy `HH:MM`. Giờ chạy tính theo múi giờ trình duyệt lúc tạo lịch (phút lệch UTC, -720…840, lưu cùng lịch) vì container chạy UTC; Việt Nam không đổi giờ mùa hè nên đủ dùng.
- Ai đăng nhập cũng xem được danh sách (lệnh, phạm vi, ngày, giờ, lần tới, lần gần nhất, người tạo, bật/tắt). Chỉ `admin` tạo, bật/tắt, xóa; `viewer` gửi thẳng POST nhận 403. Tạo lịch (POST `/schedules`) luôn qua trang xác nhận (tóm tắt, số máy hiện khớp, cảnh báo với Restart/Shutdown), chỉ tạo khi POST lại với `confirm=1` và form được kiểm tra lại. Bật/tắt (POST `/schedules/{id}/toggle`) và xóa (POST `/schedules/{id}/delete`) không cần xác nhận vì không tác động máy; lệnh đã tạo trước đó giữ nguyên.
- Server kiểm tra mỗi 30 giây. Một lần chạy đến hạn khi đã qua giờ chạy dưới 10 phút (server tắt lâu hơn thì bỏ lần đó, tránh restart máy giữa giờ làm việc), sau lúc tạo lịch và sau `last_run_at`. Server ghi `last_run_at` (giờ chạy dự kiến) trước khi tạo lệnh, nên một lần không bao giờ chạy hai lượt. Lệnh tạo bằng đúng đường hàng loạt (`create_many`: `command.create` cho từng máy, `command.bulk`), mang tên người tạo lịch; máy offline thì lệnh chờ đến hạn chót như thường. Người tạo không còn là `admin` thì bỏ lần chạy đó và ghi `schedule.skip`.
- Audit: `schedule.create` (toàn bộ tham số), `schedule.toggle`, `schedule.delete`, `schedule.run` (người thực hiện là hệ thống; giờ dự kiến, danh sách máy, `cmd_id`), `schedule.skip`.

Vai trò và quản lý người dùng (bước 3.2):

- `viewer` xem được mọi trang (danh sách, chi tiết, phần mềm, lịch sử, audit, cài agent) nhưng không thấy nút ra lệnh, ô sửa tag và phần thao tác hàng loạt; gửi thẳng POST vẫn nhận 403. Vai trò được đọc lại từ `users` ở mỗi yêu cầu, nên đổi vai trò có hiệu lực ngay.
- `/users` (chỉ `admin`, `viewer` nhận 403): danh sách tài khoản (tên, vai trò, đã thiết lập TOTP chưa, lúc tạo); tạo tài khoản (tên 1–64 ký tự `[A-Za-z0-9._-]`, không trùng không phân biệt hoa thường) với mật khẩu tạm 20 ký tự do server sinh, hiện cho admin đúng một lần, không lưu, không log; tài khoản mới chưa có TOTP nên lần đăng nhập đầu phải đặt mật khẩu mới và quét mã. Đổi vai trò. Đặt lại mật khẩu (có bước xác nhận): mật khẩu tạm mới, xóa TOTP, hủy mọi session của tài khoản đó.
- Không tự đổi vai trò hay đặt lại mật khẩu của chính mình ở trang này; không hạ admin cuối cùng. Chưa có xóa tài khoản (`commands.created_by` tham chiếu `users`).
- Audit: `user.create` (tên, vai trò), `user.role` (cũ, mới), `user.reset`.

Thu hồi máy (bước A):

- Trang chi tiết máy có nút **Thu hồi máy…** (chỉ `admin`, POST `/machines/{id}/revoke`, xác nhận lần hai với `confirm=1`). Trong một transaction: `cert_fingerprint` thành NULL (gateway trả 403 cho chứng chỉ đó), `online = 0`, lệnh `pending`/`sent` của máy thành `expired`, ghi `machine.revoke` (hostname, fingerprint, số lệnh bị hủy). Sau đó đóng kết nối đang mở. Dòng `machines` được giữ vì lịch sử tham chiếu tới nó; máy biến khỏi danh sách. Dùng lại máy: xóa `/etc/fm-agent/config.toml` rồi enroll bằng token mới.

Các crate chính: `axum` (HTTP và WebSocket), `rustls` (TLS và mTLS), `sqlx` với SQLite (truy vấn được kiểm tra lúc biên dịch, kèm migration), `askama` (template HTML), `rust-embed` (nhúng file tĩnh), `argon2` + `totp-rs` (đăng nhập).

## Giao thức agent – server

Agent và server nói chuyện qua một WebSocket duy nhất, chạy trên mTLS ở cổng 8443. Mỗi tin nhắn là một khung JSON có trường `type` và `v` (phiên bản giao thức). Với dưới 50 máy thì JSON đủ nhẹ, lại dễ đọc khi cần gỡ lỗi.

| Chiều | `type` | Nội dung chính | Khi nào gửi |
| --- | --- | --- | --- |
| Agent → Server | `hello` | phiên bản agent, hostname, hash của inventory gần nhất | Ngay sau khi kết nối |
| Agent → Server | `heartbeat` | CPU, RAM, đĩa, uptime, IP, người đang đăng nhập, `user_activity` (tùy chọn) | Mỗi 30 giây |
| Agent → Server | `inventory` | phần cứng, hệ điều hành, gói, bản cập nhật, cần khởi động lại, `auto_upgrades` (tùy chọn) | Khi hash thay đổi hoặc server yêu cầu |
| Agent → Server | `cmd_ack` | `cmd_id`, đã nhận | Ngay khi nhận lệnh |
| Agent → Server | `cmd_result` | `cmd_id`, trạng thái, mã thoát, log (tối đa 64 KB) | Khi lệnh chạy xong |
| Server → Agent | `welcome` | thời gian server, chu kỳ heartbeat, `want_inventory` (server cần inventory mới), `agent_update` (phiên bản và SHA-256 của gói agent đã ký, nếu có) | Đáp lại `hello` |
| Server → Agent | `command` | `cmd_id`, `action`, tham số, hạn chót | Khi admin bấm, hoặc khi máy kết nối lại mà còn lệnh đang chờ |

Các quy tắc:

- **Không chạy lặp**: mỗi lệnh có `cmd_id` là UUID. Agent ghi các `cmd_id` đã chạy vào `/var/lib/fm-agent/done.log`, nên một lệnh bị gửi lại sau khi mất kết nối sẽ không chạy lần hai. Chi tiết:
  - Mỗi dòng là `<cmd_id> <trạng thái>`: `start` được ghi và `fsync` **trước** khi chạy, rồi `done` / `failed` / `expired` khi có kết quả (trước khi gửi `cmd_result`, và với reboot/shutdown là trước khi gọi `systemctl`).
  - Nhận lại `cmd_id` đã có kết quả: không chạy, gửi lại `cmd_result` với trạng thái đã ghi (kết quả cũ có thể đã mất cùng kết nối). Đang chạy: bỏ qua. Chỉ có `start` mà agent không còn chạy nó (agent bị tắt giữa chừng): không chạy lại, báo `failed`.
  - Không ghi được `done.log` thì không chạy, báo `failed`. File được viết gọn khi quá 10 000 dòng, giữ 5 000 lệnh gần nhất.
- **Hạn chót**: lệnh quá hạn thì bị bỏ, không chạy. Mặc định: `reboot` và `shutdown` hết hạn sau 15 phút, `update` sau 24 giờ, `refresh` sau 15 phút. Agent nhận lệnh đã quá hạn thì ghi `expired` vào `done.log` và trả `cmd_result` trạng thái `expired`.
- **Tham số của `action`**: `update` có `mode` = `security` hoặc `all`, và `low_priority` (tùy chọn, mặc định `false`, chỉ gửi khi `true`): agent chạy mọi bước apt/dpkg qua `/usr/bin/nice -n 19 /usr/bin/ionice -c 3 --` (tiến trình con kế thừa), dùng cho lệnh tự cập nhật khi máy rảnh. `reboot` và `shutdown` có `delay_min` (0–30) và `message` để báo cho người đang dùng máy. `message` tối đa 500 byte và không chứa ký tự điều khiển ngoài xuống dòng. Trên dây, `action` và `params` nằm cùng cấp với `cmd_id` và `expires_at` (Unix giây), ví dụ `{"type":"command","v":1,"cmd_id":"…","expires_at":1765790000,"action":"reboot","params":{"delay_min":5,"message":"…"}}`; `refresh` không có `params`.
- **`heartbeat.top_procs`** (tùy chọn, thêm sau, không đổi `v`): tối đa 5 tiến trình (không tính luồng) ngốn CPU nhất trong chu kỳ vừa qua, từ 1% CPU toàn máy trở lên, nhiều nhất trước; mỗi phần tử `{"pid","name","exe"?,"user"?,"cpu_pct"}`. `cpu_pct` tính trên toàn máy (0–100); `name` 1–64 byte, `user` tối đa 64 byte, `exe` tối đa 512 byte, không có ký tự điều khiển. `exe` đọc từ `/proc/<pid>/exe` nên giữ đuôi `" (deleted)"` khi file đã bị xóa; thiếu khi không đọc được (luồng nhân). `user` là tên theo `/etc/passwd`, không có thì là UID. Agent đọc bằng `sysinfo` mỗi heartbeat. Server dùng để phát hiện tiến trình chiếm CPU bất thường kéo dài (`/alerts`) và hiện ở trang máy.
- **Trường tùy chọn thêm sau** (không đổi `v`): `heartbeat.user_activity` là `{"state":"no_session"}`, `{"state":"active"}` hoặc `{"state":"idle","idle_s":<giây>}`; `inventory.auto_upgrades` là bool. Thiếu thì coi như không biết; bên cũ bỏ qua trường lạ. `auto_upgrades` chỉ vào hash inventory khi có, nên hash của agent cũ không đổi.
- **Phạm vi các trường khác**: `heartbeat_interval_s` trong `welcome` nằm trong 5–300 giây; `cpu_pct` trong `heartbeat` là số hữu hạn 0–100; `log` trong `cmd_result` tối đa 64 KiB (agent giữ phần cuối nếu dài hơn). Giá trị sai bị từ chối ngay khi deserialize (`fm-proto`).
- **Hai chiều tách biệt**: tin nhắn Agent → Server và Server → Agent là hai kiểu riêng, nên một bên không nhận nhầm tin nhắn của chiều kia.
- **Lệch phiên bản**: server chấp nhận agent cũ hơn tối đa một phiên bản giao thức, và hiển thị cảnh báo trên giao diện.

## Lược đồ dữ liệu SQLite

Toàn bộ dữ liệu nằm trong một file `fm.db` có 14 bảng, chạy ở chế độ WAL để đọc và ghi cùng lúc mà không khóa nhau. Heartbeat chỉ cập nhật trạng thái mới nhất, không lưu lịch sử, nên với 50 máy file cũng chỉ vài chục MB.

| Bảng | Cột chính | Ghi chú |
| --- | --- | --- |
| `machines` | `id`, `hostname`, `cert_fingerprint`, `tags`, `enrolled_at`, `last_seen`, `online`, `agent_version` | Mỗi máy một dòng |
| `machine_state` | `machine_id`, `cpu_pct`, `mem_used`, `mem_total`, `disk_json`, `uptime`, `ips_json`, `logged_users_json`, `user_activity_json`, `top_procs_json`, `updated_at` | Ghi đè sau mỗi heartbeat; `ips_json` và `logged_users_json` là mảng JSON vì một máy có nhiều IP và nhiều người đăng nhập; `user_activity_json`, `top_procs_json` NULL khi agent cũ |
| `inventory` | `machine_id`, `hash`, `hw_json`, `os_json`, `net_json`, `updates_count`, `security_updates`, `reboot_required`, `auto_upgrades`, `collected_at` | Ghi đè khi hash thay đổi; `net_json` là mảng card mạng (tên, MAC, IP); `collected_at` là lúc server nhận |
| `packages` | `machine_id`, `name`, `version`, `source` (deb/snap) | Thay cả bộ khi inventory đổi; có index theo `name` để tìm máy nào cài gì |
| `pending_updates` | `machine_id`, `name`, `version`, `security` | Bản cập nhật đang chờ (bước B); thay cả bộ cùng transaction với `packages` |
| `commands` | `id`, `machine_id`, `action`, `params_json`, `status`, `created_by`, `created_at`, `expires_at`, `finished_at`, `exit_code`, `log` | `id` là `cmd_id` (UUID dạng chuỗi). `status`: pending (đã ghi, chưa gửi) → sent (đã ghi xuống WebSocket) → running (agent gửi `cmd_ack`) → done / failed / expired; admin hủy lệnh còn pending thì thành cancelled. `params_json` NULL với `refresh`; `created_by` NULL khi lệnh do hệ thống tạo |
| `schedules` | `id`, `name`, `action`, `params_json`, `tag`, `machine_id`, `weekdays`, `time_min`, `tz_offset_min`, `enabled`, `created_by`, `created_at`, `last_run_at` | Lịch bảo trì. Phạm vi: `machine_id` (một máy) hoặc `tag`, không bao giờ cả hai; cả hai NULL là mọi máy; `weekdays` là bitmask, bit 0 = thứ Hai; `time_min` là phút từ 00:00 theo múi giờ `tz_offset_min`; `last_run_at` là giờ dự kiến của lần chạy gần nhất |
| `auto_update_policies` | `id`, `name`, `tag`, `machine_id`, `idle_min`, `cpu_max`, `window_start_min`, `window_end_min`, `tz_offset_min`, `enabled`, `created_by`, `created_at` | Tự cập nhật khi máy rảnh. Phạm vi như `schedules`; khung giờ là phút từ 00:00 theo `tz_offset_min`, cả hai NULL là mọi lúc |
| `cpu_alerts` | `id`, `machine_id`, `kind`, `level`, `pid`, `proc_name`, `exe`, `proc_user`, `suspicious`, `started_at`, `opened_at`, `last_hot_at`, `ended_at`, `cpu_sum`, `samples`, `cpu_peak`, `ack_by`, `ack_at` | Cảnh báo CPU cao. `kind`: `process` hoặc `total`; `level`: `info`, `warn` hoặc `suspicious`; `ended_at` NULL là đang mở; `suspicious` là lý do đáng ngờ hoặc NULL; trung bình = `cpu_sum / samples`. Index `(machine_id, ended_at)` |
| `cpu_alert_ignores` | `id`, `proc_name`, `tag`, `created_by`, `created_at` | Tiến trình được phép chiếm CPU; `tag` NULL là mọi máy. Duy nhất theo (tên không phân biệt hoa thường, tag) |
| `users` | `id`, `username`, `password_hash`, `totp_secret`, `totp_last_step`, `role`, `created_at` | `role`: admin hoặc viewer. `username` không phân biệt hoa thường. `totp_secret` NULL nghĩa là chưa thiết lập: lần đăng nhập tới buộc đổi mật khẩu và quét mã. `totp_last_step` là bước 30 giây của mã đã dùng gần nhất, để mỗi mã chỉ dùng một lần |
| `sessions` | `token_hash`, `user_id`, `stage`, `setup_secret`, `failed_attempts`, `created_at`, `expires_at` | Chỉ lưu SHA-256 của token trong cookie. `stage`: `totp` (đã qua mật khẩu, chờ mã), `setup` (chờ thiết lập lần đầu), `full` (đã đăng nhập). Session chờ hết hạn sau 10 phút, session đầy đủ sau 8 giờ |
| `audit_log` | `id`, `ts`, `user_id`, `action`, `target`, `detail` | Chỉ thêm, không sửa, không xóa (trigger chặn `UPDATE`/`DELETE`); `user_id` NULL khi thao tác đến từ CLI trên server hoặc từ hệ thống |
| `enroll_tokens` | `token_hash`, `expires_at`, `used_by` | Mỗi token dùng được một lần; `token_hash` là SHA-256 của phần bí mật |

Thời gian trong mọi bảng lưu dạng Unix giây (`INTEGER`).

Một số truy vấn cần nhanh, được hỗ trợ bằng index:

- Danh sách máy kèm số bản cập nhật: `machines` JOIN `inventory`.
- Máy nào cài phần mềm X: index trên `packages(name)`.
- Lệnh đang chờ của một máy khi nó kết nối lại: index trên `commands(machine_id, status)`.

## Luồng chức năng chính

**Online / offline.** Máy có kết nối WebSocket đang mở thì là online. Quá 90 giây không có heartbeat thì chuyển sang offline. Máy ở xa rớt VPN sẽ hiện offline, kèm thời điểm liên lạc lần cuối. Khi VPN nối lại, agent tự kết nối lại và máy online trở lại sau vài giây.

**Thu thập inventory.** Agent tính hash của toàn bộ inventory và chỉ gửi khi hash khác lần trước. Nút "Làm mới" trên giao diện gửi lệnh `refresh` để buộc agent thu lại ngay.

- **Hash**: SHA-256 (64 ký tự hex) của JSON mọi trường trừ chính hash, sau khi sắp xếp mọi danh sách, nên thứ tự đọc không làm đổi hash.
- **Đồng bộ khi kết nối**: `hello` mang hash của bản mới nhất agent có. Server so với hash đang lưu: khác, hoặc `hello` không có hash, thì `welcome` đặt `want_inventory = true` và agent gửi ngay khi có (kể cả khi thu xong sau đó). Nhờ vậy agent khởi động lại hoặc DB khôi phục từ backup không làm server giữ inventory cũ.
- **Trong phiên**: mỗi lần thu được bản có hash khác bản server đang có thì agent gửi.
- **Lưu ở server**: ghi đè dòng `inventory` và thay cả bộ `packages` và `pending_updates` của máy trong một transaction. `inventory` giữ thêm số lượng (`updates_count`, `security_updates`) cho danh sách máy. Trang chi tiết máy có thẻ **Bản cập nhật đang chờ** (tên gói, phiên bản mới, bảo mật hay thường; bản vá bảo mật trước, tối đa 500 dòng; thu gọn khi quá 20 gói). Migration của bước B làm hỏng hash inventory đang lưu, nên khi server khởi động lại mọi agent được xin gửi lại inventory đầy đủ.

**Cập nhật** (`update`):

1. Agent kiểm tra khóa dpkg. Nếu `unattended-upgrades` hoặc người dùng đang chạy apt thì chờ, tối đa 10 phút.
2. Chạy `apt-get update`.
3. Chạy `apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade` với `DEBIAN_FRONTEND=noninteractive`. Nếu `mode` = `security` thì chỉ cài các bản vá bảo mật, dùng `unattended-upgrade`.
4. Chạy `snap refresh`.
5. Thu lại inventory và gửi `cmd_result` kèm log. Nếu cần khởi động lại, giao diện hiện cờ báo nhưng không tự restart.

Chi tiết cài đặt:

- Khóa dpkg được xem qua `/proc/locks` (khóa `fcntl` trên `/var/lib/dpkg/lock-frontend`, `/var/lib/dpkg/lock`, `/var/lib/apt/lists/lock`, `/var/cache/apt/archives/lock`), thăm dò mỗi 5 giây; quá 10 phút thì `failed` và không chạy gì. `apt-get` còn được đặt `-o DPkg::Lock::Timeout=120` phòng khi khóa bị giành ngay sau lúc kiểm tra.
- `/var/lib/dpkg/updates` còn file nghĩa là lần cài trước bị ngắt: chạy `dpkg --force-confold --configure -a` trước tiên.
- `snap refresh` chỉ chạy khi `mode` = `all` (mode `security` chỉ cài bản vá bảo mật qua `unattended-upgrade -v`), và vẫn chạy dù bước apt lỗi; máy không có snap thì bỏ qua.
- apt chạy với `DEBIAN_FRONTEND=noninteractive`, `APT_LISTCHANGES_FRONTEND=none`, `LC_ALL=C`. Giới hạn thời gian: `apt-get update` 10 phút, nâng cấp 2 giờ, `snap refresh` 30 phút.
- Log gồm từng dòng lệnh (`$ …`) kèm stdout/stderr; mã thoát là của bước lỗi đầu tiên (0 nếu không lỗi). Gửi lên giữ 64 KiB cuối.

**Restart / Shutdown** (`reboot`, `shutdown`):

1. Admin chọn thời gian chờ 0–30 phút và lời nhắn, rồi xác nhận lần hai trên giao diện.
2. Agent gửi thông báo tới phiên desktop của người đang dùng máy (qua `notify-send` dưới user đó) và gửi `cmd_ack`.
3. Hết thời gian chờ, agent gửi `cmd_result` trước, rồi mới gọi `systemctl reboot` hoặc `systemctl poweroff`.
4. Với restart: khi agent kết nối lại sau khi máy khởi động, server ghi nhận lệnh đã hoàn tất.

Chi tiết cài đặt:

- Thông báo đi tới mỗi người đăng nhập (theo `utmp`) có D-Bus phiên ở `/run/user/<uid>/bus`: `runuser -u <user> -- notify-send --urgency=critical --app-name="Fleet manager" -- <tiêu đề> <lời nhắn>` với `DBUS_SESSION_BUS_ADDRESS` và `XDG_RUNTIME_DIR` của user đó. Tiêu đề kiểu "Máy sẽ khởi động lại sau 5 phút"; lời nhắn trống thì dùng "Hãy lưu công việc đang làm.". Gửi thông báo lỗi không chặn lệnh.
- Agent ghi `done` vào `done.log`, đưa `cmd_result` vào hàng gửi, chờ tối đa 10 giây tới khi nó được ghi xuống WebSocket, rồi gọi `systemctl`. Mất mạng thì vẫn tắt máy; khi nối lại, server gửi lại lệnh `running` và agent trả lại kết quả đã ghi.

**Thực thi trên agent.** Lệnh chạy trong task nền, tách khỏi phiên WebSocket, nên `update` dài không chặn heartbeat và vẫn chạy tiếp nếu kết nối rớt. `cmd_ack`/`cmd_result` đi qua một hàng gửi; phiên đang mở lấy ra gửi lên. `update`, `reboot`, `shutdown` chạy lần lượt, không chồng nhau. Mọi lệnh hệ thống đi qua trait `System`, chỉ chạy được các chương trình cố định (`apt-get`, `dpkg`, `unattended-upgrade`, `snap`, `systemctl`, `runuser`), không qua shell.

**Máy offline lúc admin bấm.** Lệnh nằm ở trạng thái `pending`. Khi máy kết nối lại trước hạn chót thì lệnh được gửi xuống; quá hạn thì chuyển sang `expired` và hiện trong lịch sử. Không có chức năng Wake-on-LAN, vì máy ở xa nằm ngoài mạng LAN của công ty.

## Bảo mật

Server có quyền ra lệnh cho mọi máy, nên chiếm được server là chiếm được cả 50 máy. Vì vậy server chỉ mở ra mạng nội bộ và VPN, không mở ra internet, và mọi lớp đều phải xác thực.

**Đăng ký máy (enrollment):**

1. Admin tạo một token đăng ký trên trang **Cài agent** (nút "Tạo token đăng ký", chỉ `admin`; token và lệnh enroll đầy đủ hiện đúng một lần, không lưu, không log; audit `enroll_token.create` kèm `user_id`), hoặc bằng `fm-server token create` chạy trong container. Token dùng một lần và hết hạn sau 24 giờ. DB chỉ lưu SHA-256 của phần bí mật.
2. Cài agent bằng `fm-agent enroll --server fm.cba-ops:8443 --token <token>`. Agent tự sinh khóa riêng (ed25519) ngay trên máy và gửi yêu cầu cấp chứng chỉ (CSR) kèm token tới `POST /enroll` ở cổng 8443.
3. Server ký chứng chỉ client bằng CA nội bộ của nó, hạn 1 năm. Khóa riêng không bao giờ rời khỏi máy.
4. Gỡ máy: admin thu hồi trên giao diện. Server xóa fingerprint khỏi bảng `machines` và đóng kết nối ngay.

Chi tiết:

- **Định dạng token**: `<bí mật>.<fingerprint CA>`: 32 ký tự hex (16 byte ngẫu nhiên), dấu chấm, rồi 64 ký tự hex SHA-256 của chứng chỉ CA. Lúc enroll agent chưa có file CA, nên nó chỉ chấp nhận server có chuỗi chứng chỉ chứa đúng CA mang fingerprint này; không khớp thì dừng ở bước bắt tay TLS, trước khi gửi token. Chỉ phần bí mật được gửi lên server.
- **Kiểm tra token**: xét token, tạo dòng `machines`, ký chứng chỉ và đánh dấu `used_by` trong cùng một transaction. Lỗi ở bất kỳ bước nào thì token vẫn còn nguyên. Agent chỉ nhận mã lỗi chung (403), lý do cụ thể ghi ở log server.
- **Chứng chỉ client**: server chỉ lấy khóa công khai từ CSR (bắt buộc ed25519); tên (`fm-machine-<id>`), hạn, cờ không phải CA và mục đích `clientAuth` do server tự đặt.
- **Khóa và chứng chỉ**: mọi khóa của kênh agent đều là ed25519. Riêng trang quản lý ở cổng 443 dùng CA thứ hai, `/data/ca/web-ca.crt` (ECDSA P-256, hạn 20 năm), vì Chrome và Firefox không nhận chứng chỉ ed25519; admin import `web-ca.crt` vào trình duyệt một lần. Muốn dùng chứng chỉ của công ty thì đặt `FM_WEB_CERT` và `FM_WEB_KEY`. CA hạn 20 năm, chỉ ký chứng chỉ lá. Chứng chỉ server được cấp lại mỗi lần server khởi động (hạn 1 năm), với tên lấy từ `FM_SERVER_NAMES`.
- **Trên máy trạm**: `/etc/fm-agent/` chứa `agent.key` (quyền 0600), `agent.crt`, `ca.crt` và `config.toml`. `config.toml` được ghi cuối cùng; có file này nghĩa là đã enroll, và `fm-agent enroll` từ chối chạy lại.
- **Crypto provider**: rustls dùng `ring` để không phải build `aws-lc-rs`. Từ rustls 0.23.48 provider này bị đánh dấu deprecated vì không hỗ trợ trao đổi khóa hậu lượng tử; chấp nhận được vì cổng chỉ mở trong LAN/VPN.

**Kênh agent – server:**

- Hai chiều đều xác thực bằng mTLS (TLS 1.3, `rustls`). Agent chỉ tin CA của server được ghim trong file cấu hình, không tin CA của hệ thống.
- Agent không có lệnh nào chạy shell tùy ý. Chỉ có 4 `action` cố định, và tham số được kiểm tra theo kiểu dữ liệu (ví dụ `delay_min` phải nằm trong 0–30).

**Trang quản lý:**

- Đăng nhập bằng mật khẩu (băm bằng argon2id) cộng TOTP. Session cookie có cờ `HttpOnly`, `Secure`, `SameSite=Strict`, hết hạn sau 8 giờ. Chi tiết:
  - Luồng: mật khẩu → mã TOTP → session đầy đủ (token mới, cookie `__Host-fm_session`). Tài khoản chưa có TOTP (kể cả admin đầu tiên với mật khẩu tạm) phải đặt mật khẩu mới (ít nhất 12 ký tự, khác mật khẩu cũ) và quét mã QR trước khi vào được trang; mật khẩu tạm trong log hết tác dụng ngay sau đó.
  - argon2id với tham số OWASP (19 MiB, 2 vòng, 1 luồng). Tài khoản không tồn tại vẫn tốn thời gian băm như thật.
  - TOTP: SHA-1, 6 số, 30 giây, chấp nhận lệch ±1 bước. Mỗi mã chỉ dùng một lần. Mã QR vẽ bằng SVG (crate `qrcodegen`), kèm khóa base32 để nhập tay.
  - Chống dò: một IP sai mật khẩu hoặc mã quá 10 lần trong 15 phút thì bị chặn tới hết 15 phút; một session chờ nhập sai mã 5 lần thì bị hủy, phải nhập lại mật khẩu.
  - Đổi mật khẩu thì mọi session khác của tài khoản bị hủy. Đăng xuất xóa session trong DB.
  - Chống CSRF: ngoài `SameSite=Strict`, yêu cầu POST có header `Origin` khác `Host` bị từ chối (403).
  - Header: `Content-Security-Policy` chỉ cho script, style từ chính server (không script inline), `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` (không dùng `no-referrer`, vì khi đó trình duyệt gửi form với `Origin: null` và bị kiểm tra Origin chặn), trang HTML `Cache-Control: no-store`.
  - Audit: `login`, `login.fail` (kèm bước và IP), `logout`, `user.setup`, `user.create`, `command.create` (kèm `cmd_id`, action, tham số, hạn chót), `command.bulk` (lô lệnh hàng loạt), `machine.tags` (tag cũ và mới), `machine.revoke`, `enroll_token.create`, `command.cancel`, `user.role`, `user.reset`, `schedule.create`, `schedule.toggle`, `schedule.delete`, `schedule.run`, `schedule.skip`, `cpu_alert.ack`, `cpu_alert.ignore_add`, `cpu_alert.ignore_delete`.
- Hai vai trò: `viewer` chỉ được xem, `admin` được ra lệnh.
- Lệnh `reboot`, `shutdown`, và mọi thao tác hàng loạt đều phải xác nhận lần hai.
- Mọi thao tác ghi vào `audit_log`, gồm ai, lúc nào, trên máy nào và tham số gì.

**Mạng:**

- Cổng 443 và 8443 chỉ mở cho mạng LAN và dải IP của VPN, chặn từ WAN trên firewall.
- Server chạy bằng user không phải root bên trong container, filesystem của container ở chế độ read-only trừ volume `/data`.

## Triển khai và vận hành

Server cần 1 vCPU, 512 MB RAM và 5 GB đĩa, chạy trên máy chủ nội bộ mà cả mạng LAN lẫn VPN đều truy cập được.

**Server** — chạy trong Docker Compose:

- Một service trong Docker Compose (`deploy/docker-compose.yml`). Image (`deploy/Dockerfile.server`) build nhiều tầng: binary tĩnh musl đặt trên nền `scratch`, không có shell hay trình quản lý gói, chạy bằng user 10001.
- Container chạy với filesystem chỉ đọc (`read_only: true`, chỉ `/data` và `/tmp` ghi được), bỏ mọi capability, `no-new-privileges`. Để user không phải root mở được cổng 443 trong container, compose đặt `net.ipv4.ip_unprivileged_port_start=0`.
- `FM_SERVER_NAMES` bắt buộc đặt trong `deploy/.env` (compose báo lỗi nếu thiếu).
- Dữ liệu, gồm `fm.db` và CA nội bộ, nằm trong volume mount vào `/data`.
- Cấu hình qua biến môi trường: `FM_DATA_DIR` (mặc định `/data`), `FM_AGENT_LISTEN` (mặc định `0.0.0.0:8443`), `FM_WEB_LISTEN` (mặc định `0.0.0.0:443`), `FM_WEB_CERT` và `FM_WEB_KEY` (tùy chọn, file PEM chứng chỉ và khóa của công ty cho cổng 443; không đặt thì dùng CA web nội bộ), `FM_SERVER_NAMES` (tên DNS/IP ghi vào chứng chỉ server, cách nhau bằng dấu phẩy, ví dụ `fm.cba-ops,10.8.0.1`), `FM_AGENT_DEB` (gói `.deb` của agent để phát cho máy trạm, mặc định `/dist/fm-agent.deb`), `RUST_LOG` (mức log).

Lần chạy đầu, server tự tạo hai CA nội bộ (kênh agent và trang quản lý), chứng chỉ cho chính nó, và tài khoản `admin` đầu tiên. Mật khẩu tạm được in ra log đúng một lần; đây là ngoại lệ có chủ đích của quy tắc không log bí mật, vì lần đăng nhập đầu bắt đổi mật khẩu và bật TOTP.

**Agent**:

- Phát hành dưới dạng gói `.deb` (build bằng `cargo-deb`, cấu hình trong `crates/fm-agent/Cargo.toml`), kèm unit systemd `deploy/fm-agent.service`. Binary tĩnh musl nên gói không phụ thuộc thư viện nào và cài được trên mọi bản Ubuntu.
- Unit được bật sẵn nhưng có `ConditionPathExists=/etc/fm-agent/config.toml`: trước khi enroll, service không chạy (không khởi động lại liên tục). Sau `fm-agent enroll` chạy `systemctl start fm-agent`. Service chạy bằng root, `Restart=always`, `KillMode=process` (agent chết hay bị restart thì apt/dpkg nó đang chạy vẫn làm nốt, không bị giết giữa chừng), có `/var/lib/fm-agent` (`StateDirectory`) cho giai đoạn 2, log vào journald. Sandbox của unit chỉ ở mức không cản apt (`PrivateTmp`, `ProtectControlGroups`, `LockPersonality`): không dùng `ProtectKernelModules`/`ProtectKernelTunables`, vì apt, dpkg và script cài gói chạy dưới agent kế thừa sandbox, và hai cờ đó làm hỏng việc cài kernel mới (`/usr/lib/modules` bị che), DKMS và script gọi `sysctl`.
- Cài hàng loạt bằng một script ngắn hoặc Ansible: `apt install ./fm-agent.deb && fm-agent enroll ... && systemctl start fm-agent`.
- Phát gói: image server đóng sẵn gói agent ở `/dist/fm-agent.deb` (đổi bằng `FM_AGENT_DEB`), nạp vào RAM khi khởi động, và phát ở cổng 8443: `GET /download/fm-agent.deb` và `GET /download/fm-agent.deb.sha256` (định dạng `sha256sum`). Không cần chứng chỉ client vì máy chưa enroll cũng phải tải được; gói không chứa bí mật và cổng chỉ mở trong LAN/VPN. Không có file thì hai đường dẫn trả 404. Trang **Cài agent** (`/install`, cần đăng nhập) hiện SHA-256 và lệnh: máy mới tải bằng `curl -k` rồi `sha256sum -c` theo giá trị trên trang (kênh HTTPS tin cậy); máy đã enroll tải bằng `--cacert /etc/fm-agent/ca.crt`. Cài bằng `dpkg -i` để cài đè được khi số phiên bản chưa đổi. Gói có thể kèm chữ ký (`fm-agent.deb.sig`) cho tự cập nhật.
- Cập nhật agent (bước 3.3): xem mục **Tự cập nhật agent** dưới đây.
- Script cài đặt của gói: cargo-deb chỉ sinh `postinst`/`prerm`/`postrm` cho unit khi có `maintainer-scripts` (`crates/fm-agent/debian/`); bản 0.1.0 thiếu khóa này nên unit không được bật khi cài. Từ 0.2.0: cài lần đầu thì bật unit (không khởi động), gỡ thì dừng, nâng cấp thì **không** dừng hay khởi động lại service (`stop-on-upgrade = false`, `restart-after-upgrade = false`), vì agent tự cài bằng `dpkg -i` từ chính service và dừng service sẽ giết luôn dpkg. Cài tay thì `systemctl restart fm-agent` sau `dpkg -i`.

**Tự cập nhật agent:**

- **Ký**: ed25519 bằng `ring` (không thêm crate), khóa riêng giữ ngoại tuyến trên máy build, server không có khóa ký nên chiếm được server cũng không đẩy được gói lạ xuống máy. `cargo xtask update-keygen --key <file>` tạo khóa (file 0600, định dạng `fm-agent-update-key v1` + PKCS#8 hex, không ghi đè) và ghi khóa công khai (64 hex) vào `deploy/agent-update.pub`; file này được commit và nhúng vào binary agent lúc build (`include_str!`). Chưa có khóa thì agent không tự cập nhật. `cargo xtask sign --key <file> [--version X.Y.Z] [--out <dir>] <gói.deb>` lấy phiên bản từ `dpkg-deb -f <gói> Version` (bỏ phần `-1`), từ chối khóa không khớp `agent-update.pub`, và ghi file chữ ký (với `--out`: `fm-agent.deb` + `fm-agent.deb.sig`).
- **File chữ ký** `fm-agent.deb.sig` (ASCII, tối đa 1 KiB, chỉ nhận dạng chuẩn): `fm-agent-update v1`, `version X.Y.Z`, `sha256 <64 hex>`, `signature <128 hex>`. Chữ ký phủ ba dòng đầu, nên phiên bản và SHA-256 không sửa được. Phiên bản chỉ gồm `MAJOR.MINOR.PATCH` bằng số, so sánh theo số.
- **Server**: nạp `<FM_AGENT_DEB>.sig` cạnh gói nếu có; chữ ký sai định dạng hoặc SHA-256 không khớp gói thì bỏ qua (log lỗi, gói vẫn phát để cài tay). Phát thêm `GET /download/fm-agent.deb.sig` ở cổng 8443 (404 nếu chưa ký). `welcome` mang `agent_update: {version, sha256}` khi có gói ký; trường được bỏ khi không có, agent cũ bỏ qua trường lạ. Trang **Cài agent** hiện phiên bản đã ký. Gói ký được mount vào `/dist` (compose: `./dist:/dist:ro`) vì gói trong image build lại sẽ khác byte với gói đã ký.
- **Agent**: nhận `welcome` có bản mới hơn bản đang chạy thì (trong task riêng, chỉ xét thông báo mới nhất): tải `.sig` qua kênh mTLS (CA đã ghim), kiểm tra chữ ký bằng khóa nhúng sẵn, yêu cầu phiên bản trong file ký lớn hơn bản đang chạy (không hạ cấp), ghi `"<phiên bản> <unix>"` vào `/var/lib/fm-agent/update.attempt` (fsync) rồi mới tải gói (tối đa 64 MiB, 10 phút), so SHA-256, ghi `/var/lib/fm-agent/fm-agent-update.deb` (0600), giữ khóa "đang bận" chung với update/reboot/shutdown, chờ khóa dpkg tối đa 10 phút, chạy `dpkg --force-confold -i <gói>` (qua trait `System`, `DEBIAN_FRONTEND=noninteractive`, tối đa 10 phút), xóa file tạm. Thành công thì agent thoát sạch và systemd (`Restart=always`) chạy binary mới. Mỗi phiên bản chỉ thử một lần trong 24 giờ (gói lỗi không làm agent cài đi cài lại). Lỗi ở bất kỳ bước nào thì không cài gì và ghi log.
- **Phát hành**: tăng `version` trong `Cargo.toml` của workspace, build gói (`--target agent-deb`), ký với `--out deploy/dist`, bật mount `./dist:/dist:ro`, khởi động lại server; agent nối lại và tự cập nhật. Máy đang chạy bản chưa có khóa công khai (0.1.0) phải cài tay bản đầu tiên có khóa.

**Backup và giám sát:**

- `deploy/fm-backup.sh` chạy trên host mỗi đêm qua `fm-backup.timer` (02:30, lệch ngẫu nhiên tối đa 15 phút, `Persistent=true`): `sqlite3 fm.db ".backup"` (an toàn khi server đang chạy, WAL) ra file tạm, kiểm tra bằng `PRAGMA quick_check`, đổi tên thành `fm-<UTC>.db` trong `/var/backups/fm` (umask 077), rồi giữ 14 bản mới nhất. `fm.db` mặc định tìm trong volume Docker `deploy_fm-data` (`FM_VOLUME`, `FM_DB`, `FM_BACKUP_DIR`, `FM_KEEP` để đổi). Host cần gói `sqlite3`. Cách khác là dùng `litestream` để sao chép liên tục sang một nơi khác.
- Thư mục CA (`/data/ca/` trong volume) không nằm trong backup hằng đêm: backup riêng một lần (tar + mã hóa đối xứng bằng gpg), cất ngoại tuyến ở hai nơi; hướng dẫn trong README. Mất CA thì phải đăng ký lại toàn bộ máy; lộ CA thì giả được server và máy trạm.
- Server mở `/healthz` ở cả cổng 8443 và 443 để giám sát từ bên ngoài, và ghi log ra stdout. Image không có curl nên healthcheck của Compose là lệnh `fm-server healthcheck`: gọi `GET /healthz` trên cổng agent qua TLS (xác minh bằng `ca/ca.crt` với tên đầu tiên trong `FM_SERVER_NAMES`) và thử mở kết nối tới cổng 443.

**Build:**

- Một workspace Cargo gồm 3 crate: `fm-proto` (các kiểu tin nhắn dùng chung), `fm-agent`, `fm-server`.
- Build target `x86_64-unknown-linux-musl`. Bản phát hành build trong Docker trên image `rust:1-alpine` (musl là target mặc định ở đó, không cần `cross` hay `cargo-zigbuild`): `docker build -f deploy/Dockerfile.server .` ra image server, thêm `--target agent-deb --output dist` ra gói `.deb` của agent. Cấu hình `opt-level="z"`, `lto = true`, `strip = true`.
- Dự kiến kích thước: agent khoảng 5 MB, server khoảng 15 MB.
- **Phát hành**: đẩy tag `vX.Y.Z` (phải trùng `version` của workspace) thì `.github/workflows/release.yml` build bằng chính `deploy/Dockerfile.server`: đẩy image lên `ghcr.io/buihuynhhung/linux-manager` (tag `X.Y.Z`, `X.Y`, `latest`; chỉ `linux/amd64`), lấy gói `.deb` (`--target agent-deb`) và binary server (`--target server-bin`), tạo GitHub Release kèm `SHA256SUMS`, ghi chú lấy từ mục tương ứng của `CHANGELOG.md`. CI không có khóa ký: gói được ký ngoại tuyến bằng `cargo xtask sign` rồi tải `.sig` lên Release sau. Compose dùng `image: ${FM_IMAGE:-fm-server:latest}`: không đặt thì build tại chỗ như trước, đặt `FM_IMAGE` thì `docker compose pull` lấy image dựng sẵn.

## Lộ trình

Chia làm 3 giai đoạn, ước tính khoảng 7 tuần cho một người quen Rust. Mỗi giai đoạn kết thúc bằng bản chạy thử trên 2–3 máy thật, trong đó có ít nhất một máy ở xa nối qua VPN.

1. **Giai đoạn 1 – Nhìn thấy (khoảng 3 tuần)**: workspace Cargo, crate `fm-proto`, WebSocket mTLS, quy trình đăng ký máy, heartbeat, online/offline, inventory (phần cứng, hệ điều hành, gói, bản cập nhật), danh sách máy và trang chi tiết máy, đăng nhập.
   - Đạt khi: thấy đúng trạng thái và inventory của các máy thử; rút VPN thì máy chuyển offline trong vòng 90 giây.
2. **Giai đoạn 2 – Điều khiển (khoảng 2 tuần)**: hàng đợi lệnh, các lệnh `refresh`, `update`, `reboot`, `shutdown`, thông báo cho người dùng, xác nhận hai lần, lịch sử và audit log.
   - Đạt khi: cập nhật và restart thành công trên máy thử, kể cả lệnh tạo lúc máy offline rồi chạy khi máy online lại.
3. **Giai đoạn 3 – Vận hành (khoảng 2 tuần)**: thao tác hàng loạt, tag và bộ lọc, tìm máy theo phần mềm, tự cập nhật agent, backup tự động, vai trò viewer, đóng gói `.deb`.
   - Đạt khi: triển khai lên toàn bộ máy Ubuntu của công ty.

## Rủi ro và câu hỏi mở

| Rủi ro | Ảnh hưởng | Cách xử lý |
| --- | --- | --- |
| Server bị chiếm | Kẻ tấn công điều khiển được mọi máy | Chỉ mở cho LAN và VPN, đăng nhập có TOTP, agent chỉ nhận lệnh trong danh sách cố định |
| Mất CA hoặc file DB | Phải đăng ký lại toàn bộ máy | Backup CA riêng, backup DB mỗi đêm |
| `apt` treo hoặc lỗi giữa chừng | Máy ở trạng thái gói dở dang | Chờ khóa dpkg, đặt timeout, chạy `dpkg --configure -a` khi lần trước bị ngắt, gửi log về |
| Restart khi người dùng đang làm việc | Mất dữ liệu chưa lưu | Báo trước, thời gian chờ tùy chọn, xác nhận hai lần |
| Máy ở xa ít khi nối VPN | Lệnh hết hạn, inventory cũ | Hiển thị rõ "lần cuối liên lạc"; đặt hạn chót dài hơn cho `update` |
| Xung đột với `unattended-upgrades` | Hai tiến trình tranh khóa apt; máy tự cài bản vá cả khi người dùng đang làm việc | Chờ khóa; inventory báo máy nào đang bật và trang Tự cập nhật cảnh báo; tắt auto-upgrade khi đã quản lý tập trung |
| Tự cập nhật lúc người dùng quay lại | Máy chậm trong lúc cài | Chỉ chạy khi rảnh đủ lâu và CPU thấp, apt chạy `nice`/`ionice` mức thấp nhất, hạn chót 15 phút |

Câu hỏi mở:

- [ ] Server đặt ở máy chủ nào, và tên miền nội bộ là gì (ví dụ `fm.cba-ops`)?
- [ ] Dải IP của VPN là gì, để mở firewall cho cổng 443 và 8443?
- [x] Có cần đăng nhập bằng tài khoản LDAP/AD của công ty, hay tài khoản riêng của hệ thống là đủ? Chốt: tài khoản riêng là đủ, không làm LDAP/AD.
- [ ] Các máy hiện có đang bật `unattended-upgrades` không, và có giữ lại không?
- [ ] Các máy chạy những bản Ubuntu nào (22.04, 24.04)?
