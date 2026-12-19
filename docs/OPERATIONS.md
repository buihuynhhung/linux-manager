# Vận hành fleet-manager

Hướng dẫn chi tiết để triển khai, cập nhật, sao lưu và chạy thử khi phát triển. Giới thiệu chung ở [README](../README.vi.md), thiết kế ở [DESIGN.md](DESIGN.md).

## Build

Cần Rust stable (edition 2024).

```bash
# DB mẫu để macro sqlx::query! kiểm tra SQL lúc biên dịch (đường dẫn trong .env)
cargo xtask dev-db

cargo build --release
```

Bản phát hành là binary tĩnh `x86_64-unknown-linux-musl`, build trong Docker (không cần cài Rust):

```bash
# Image server
docker build -f deploy/Dockerfile.server -t fm-server .

# Gói .deb của agent, ra thư mục dist/
docker build -f deploy/Dockerfile.server --target agent-deb --output dist .
```

Trên máy Linux có Rust và `cargo-deb`: `cargo deb -p fm-agent --target x86_64-unknown-linux-musl`.

## Triển khai

### Server (Docker Compose)

```bash
cd deploy
echo 'FM_SERVER_NAMES=fm.cba-ops,10.8.0.1' > .env   # tên/IP mà agent và trình duyệt dùng
docker compose up -d --build
docker compose logs fm-server | grep temporary_password  # mật khẩu tạm của admin, lần đầu
docker compose cp fm-server:/data/ca/web-ca.crt .       # import vào trình duyệt
docker compose exec fm-server /fm-server token create   # token đăng ký máy
```

Không muốn build thì dùng image dựng sẵn trên GitHub Container Registry (mỗi bản phát hành có tag `X.Y.Z`, `X.Y` và `latest`):

```bash
echo 'FM_IMAGE=ghcr.io/buihuynhhung/linux-manager:0.4.0' >> .env
docker compose pull && docker compose up -d
```

Nâng cấp: đổi `FM_IMAGE` sang bản mới rồi chạy lại hai lệnh trên. Gói `.deb` của agent và binary server cũng có ở trang [Releases](https://github.com/buihuynhhung/linux-manager/releases), kèm `SHA256SUMS`.

Container chạy bằng user 10001, filesystem chỉ đọc trừ volume `/data`, healthcheck là `fm-server healthcheck`. Chỉ mở cổng 443 và 8443 cho LAN và dải VPN.

### Agent (gói .deb)

Image server đóng sẵn gói agent và phát ở `https://<server>:8443/download/fm-agent.deb` (không cần đăng nhập), kèm `fm-agent.deb.sha256`. Trang **Cài agent** trên web hiện đúng lệnh cho server của bạn, kèm SHA-256:

```bash
# Máy mới: chưa có CA của server nên tải bằng -k, rồi đối chiếu SHA-256 trên trang Cài agent
curl -fk -o fm-agent.deb https://fm.cba-ops:8443/download/fm-agent.deb
echo "<sha256>  fm-agent.deb" | sha256sum -c
sudo dpkg -i fm-agent.deb
sudo fm-agent enroll --server fm.cba-ops:8443 --token <token>
sudo systemctl start fm-agent
journalctl -u fm-agent -f

# Máy đã enroll: tải bằng CA đã ghim; dpkg -i cài đè kể cả khi số phiên bản chưa đổi
curl -f --cacert /etc/fm-agent/ca.crt -o fm-agent.deb https://fm.cba-ops:8443/download/fm-agent.deb
sudo dpkg -i fm-agent.deb && sudo systemctl restart fm-agent
```

Service được bật sẵn nhưng chỉ chạy khi đã có `/etc/fm-agent/config.toml`, nên khởi động lại máy sau khi enroll là agent tự chạy. (Gói 0.1.0 chưa bật unit khi cài: trên máy đã cài 0.1.0 chạy `sudo systemctl enable fm-agent` một lần, hoặc cài gói 0.2.0 trở lên.)

### Tự cập nhật agent

Agent từ bản 0.2.0 tự cài gói mới mà server phát, nếu gói có chữ ký ed25519 hợp lệ và phiên bản cao hơn bản đang chạy. Khóa riêng không nằm trên server.

Tạo khóa, một lần, trên máy an toàn:

```bash
cargo xtask update-keygen --key ~/fm-secrets/fm-update.key   # khóa riêng: cất ngoại tuyến, không commit
git add deploy/agent-update.pub && git commit -m "build: add agent update public key"
```

Build lại gói agent (khóa công khai được nhúng vào binary) và cài tay một lần lên mọi máy đang chạy bản chưa có khóa (0.1.0), theo mục trên.

Mỗi lần phát hành:

```bash
# 1. Tăng version trong Cargo.toml (workspace), ví dụ 0.2.0 → 0.3.0, và chuyển mục
#    [Unreleased] của CHANGELOG.md thành [0.3.0] - <ngày>. Commit, merge vào main.
# 2. Đẩy tag: GitHub Actions (.github/workflows/release.yml) build image lên ghcr.io,
#    build .deb + binary server, tạo Release kèm SHA256SUMS và ghi chú lấy từ CHANGELOG.
git tag -a v0.3.0 -m "v0.3.0" && git push origin v0.3.0
# 3. Khi Release xong: tải gói, ký ngoại tuyến, tải chữ ký lên Release
gh release download v0.3.0 -p 'fm-agent_*.deb' -p SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
cargo xtask sign --key ~/fm-secrets/fm-update.key fm-agent_0.3.0-1_amd64.deb
gh release upload v0.3.0 fm-agent_0.3.0-1_amd64.deb.sig
# 4. Đưa gói đã ký lên server: chép gói + .sig thành deploy/dist/fm-agent.deb và
#    fm-agent.deb.sig (hoặc chạy lại bước 3 với --out deploy/dist), bỏ dấu # ở dòng
#    "- ./dist:/dist:ro" trong deploy/docker-compose.yml (lần đầu), đổi FM_IMAGE rồi
cd deploy && docker compose pull && docker compose up -d --force-recreate
```

Không có `gh` thì tải và tải lên ở trang Release trên web (**Edit** → kéo file `.sig` vào ô tài sản). Tag phải trùng version trong `Cargo.toml` và CHANGELOG phải có mục của bản đó, nếu không workflow dừng. Không dùng GitHub Actions thì build tay như mục **Build** rồi ký như trên.

Khi server khởi động lại, mọi agent nối lại, thấy bản mới trong `welcome`, tải gói qua kênh mTLS, kiểm tra chữ ký và SHA-256, cài bằng `dpkg -i`, rồi tự khởi động lại. Trang **Cài agent** hiện phiên bản đã ký; cột phiên bản agent ở trang máy cho biết máy nào đã lên. Mỗi phiên bản chỉ được thử một lần trong 24 giờ trên mỗi máy; xem lỗi bằng `journalctl -u fm-agent | grep "agent update"`. Không có `dpkg-deb` trên máy ký thì thêm `--version 0.3.0`.

### Người dùng

Admin vào **Người dùng** (`/users`) để thêm tài khoản `admin` hoặc `viewer` (chỉ xem), đổi vai trò, hoặc đặt lại mật khẩu. Server sinh mật khẩu tạm và hiện một lần; lần đăng nhập đầu người dùng phải đặt mật khẩu mới và quét mã TOTP. Không tự hạ quyền được chính mình, và luôn phải còn ít nhất một admin.

### Backup

**Cơ sở dữ liệu** (`fm.db`): chạy `deploy/fm-backup.sh` mỗi đêm trên host bằng systemd timer. Script dùng `sqlite3 .backup` (an toàn khi server đang chạy), kiểm tra bản sao bằng `PRAGMA quick_check`, và giữ 14 bản mới nhất trong `/var/backups/fm` (quyền 0700).

```bash
sudo apt install sqlite3
sudo install -m 0755 deploy/fm-backup.sh /usr/local/sbin/fm-backup.sh
sudo install -m 0644 deploy/fm-backup.service deploy/fm-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fm-backup.timer
sudo systemctl start fm-backup.service && journalctl -u fm-backup -n 20   # chạy thử
```

Mặc định script tìm `fm.db` trong volume Docker `deploy_fm-data` (tên volume = tên thư mục Compose + `_fm-data`). Khác thì đặt `FM_VOLUME` hoặc `FM_DB` trong unit; `FM_BACKUP_DIR` và `FM_KEEP` đổi nơi lưu và số bản. Nên chép `/var/backups/fm` sang một máy khác (rsync, NAS).

Khôi phục: dừng server, chép bản backup đè lên `fm.db` trong volume (xóa `fm.db-wal`, `fm.db-shm` nếu có), giữ chủ sở hữu 10001, rồi chạy lại:

```bash
cd deploy && docker compose stop fm-server
V=$(docker volume inspect -f '{{.Mountpoint}}' deploy_fm-data)
sudo rm -f "$V/fm.db-wal" "$V/fm.db-shm"
sudo install -o 10001 -g 10001 -m 0600 /var/backups/fm/fm-<ngày>.db "$V/fm.db"
docker compose start fm-server
```

Agent tự gửi lại inventory khi kết nối (hash khác), nên khôi phục bản cũ không làm sai dữ liệu máy; lệnh và audit sau thời điểm backup thì mất.

**Thư mục CA** (`ca/` trong volume): backup riêng, **một lần** sau lần chạy đầu và mỗi khi thư mục này đổi (CA hạn 20 năm, chứng chỉ server được cấp lại lúc khởi động nhưng không cần backup). Mất `ca.key` thì phải enroll lại mọi máy; lộ `ca.key` thì ai có nó giả được server và máy trạm. Vì vậy không để CA chung với backup DB hằng đêm:

```bash
V=$(docker volume inspect -f '{{.Mountpoint}}' deploy_fm-data)
sudo tar -C "$V" -czf - ca | gpg --symmetric --cipher-algo AES256 -o fm-ca-$(date +%F).tar.gz.gpg
```

Cất file mã hóa ở hai nơi ngoại tuyến (USB trong két, kho mật khẩu của công ty), mật khẩu giữ riêng. Khôi phục: giải mã vào `ca/` của volume trước khi chạy server, chủ sở hữu 10001.

## Chạy thử khi phát triển

### Server

Cấu hình qua biến môi trường:

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `FM_DATA_DIR` | `/data` | Chứa `fm.db` và thư mục `ca/` |
| `FM_AGENT_LISTEN` | `0.0.0.0:8443` | Cổng cho agent |
| `FM_WEB_LISTEN` | `0.0.0.0:443` | Cổng trang quản lý |
| `FM_SERVER_NAMES` | `localhost` | Tên DNS/IP ghi vào chứng chỉ server, cách nhau bằng dấu phẩy |
| `FM_WEB_CERT`, `FM_WEB_KEY` | — | Chứng chỉ và khóa PEM của công ty cho cổng 443 (đặt cả hai hoặc không đặt) |
| `RUST_LOG` | `info` | Mức log |

```bash
FM_DATA_DIR=./data FM_WEB_LISTEN=127.0.0.1:8444 FM_SERVER_NAMES=localhost \
  cargo run -p fm-server
```

Lần chạy đầu, server tạo hai CA nội bộ trong `$FM_DATA_DIR/ca/` (kênh agent và trang quản lý) cùng tài khoản `admin`; mật khẩu tạm được in ra log đúng một lần. Import `ca/web-ca.crt` vào trình duyệt, mở trang quản lý, đăng nhập rồi đặt mật khẩu mới và quét mã TOTP.

### Đăng ký một máy

Trên server, tạo token (dùng một lần, hết hạn sau 24 giờ):

```bash
FM_DATA_DIR=./data cargo run -p fm-server -- token create
```

Trên máy Ubuntu, với quyền root:

```bash
fm-agent enroll --server <tên-server>:8443 --token <token>
fm-agent run
```

`enroll` sinh khóa ed25519 ngay trên máy (khóa không rời máy), lấy chứng chỉ client và ghi cấu hình vào `/etc/fm-agent/`. `run` đọc `/etc/fm-agent/config.toml` (đổi bằng `--config`).
