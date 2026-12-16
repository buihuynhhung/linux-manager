#!/bin/sh
# Backup fm.db mỗi đêm (chạy trên host bằng fm-backup.timer), giữ 14 bản.
#
#   FM_DB          đường dẫn fm.db trên host. Mặc định lấy từ volume fm-data
#                  của Compose: $(docker volume inspect -f '{{.Mountpoint}}' $FM_VOLUME)/fm.db
#   FM_VOLUME      tên volume Docker, mặc định deploy_fm-data
#   FM_BACKUP_DIR  nơi để bản backup, mặc định /var/backups/fm
#   FM_KEEP        số bản giữ lại, mặc định 14
#
# Dùng `sqlite3 .backup` (an toàn khi server đang chạy, kể cả chế độ WAL),
# kiểm tra bản sao bằng `PRAGMA quick_check`, rồi xóa bản cũ quá FM_KEEP.
# Không backup thư mục ca/ (xem README: CA backup riêng, cất ngoại tuyến).
set -eu

FM_VOLUME=${FM_VOLUME:-deploy_fm-data}
FM_BACKUP_DIR=${FM_BACKUP_DIR:-/var/backups/fm}
FM_KEEP=${FM_KEEP:-14}

case "$FM_KEEP" in
    ''|*[!0-9]*|0) echo "FM_KEEP phải là số nguyên dương" >&2; exit 2 ;;
esac

if [ -z "${FM_DB:-}" ]; then
    mountpoint=$(docker volume inspect -f '{{.Mountpoint}}' "$FM_VOLUME")
    FM_DB="$mountpoint/fm.db"
fi
[ -f "$FM_DB" ] || { echo "không thấy $FM_DB" >&2; exit 1; }
command -v sqlite3 >/dev/null || { echo "cần sqlite3: apt install sqlite3" >&2; exit 1; }

umask 077
mkdir -p "$FM_BACKUP_DIR"
stamp=$(date -u +%Y%m%d-%H%M%S)
out="$FM_BACKUP_DIR/fm-$stamp.db"
tmp="$out.tmp"
trap 'rm -f "$tmp"' EXIT

sqlite3 "$FM_DB" ".timeout 30000" ".backup '$tmp'"
check=$(sqlite3 "$tmp" "PRAGMA quick_check;")
if [ "$check" != "ok" ]; then
    echo "bản backup hỏng: $check" >&2
    exit 1
fi
mv "$tmp" "$out"
echo "backup: $out ($(wc -c < "$out") byte)"

# Giữ FM_KEEP bản mới nhất (tên có dấu thời gian nên sắp theo tên là theo thời gian).
find "$FM_BACKUP_DIR" -maxdepth 1 -type f -name 'fm-*.db' | sort -r | tail -n +"$((FM_KEEP + 1))" |
    while IFS= read -r old; do
        rm -f -- "$old"
        echo "xóa bản cũ: $old"
    done
