#!/bin/sh
# Cài DrayPulse thành dịch vụ systemd trên Linux (Debian/Ubuntu/Raspberry Pi OS…).
# Chạy lại script để nâng cấp: dữ liệu trong /var/lib/draypulse và cấu hình
# dịch vụ (cổng, HTTPS, tham số tự thêm) được giữ nguyên, chỉ đổi mục được nêu.
#
#   sudo ./install.sh [--port 8080] [--syslog 514,5514|off] [--tls auto|off] [--uninstall]
set -eu

PORT=
SYSLOG=
TLS=
UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT=$2; shift 2 ;;
    --syslog) SYSLOG=$2; shift 2 ;;
    --tls)
      TLS=$2; shift 2
      case "$TLS" in auto|off) ;; *) echo "--tls chỉ nhận auto hoặc off"; exit 1 ;; esac ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) echo "Tham số không hợp lệ: $1"; exit 1 ;;
  esac
done

[ "$(id -u)" = 0 ] || { echo "Hãy chạy bằng sudo: sudo $0 $*"; exit 1; }
command -v systemctl >/dev/null || { echo "Máy này không có systemd."; exit 1; }

UNIT=/etc/systemd/system/draypulse.service
DATA=/var/lib/draypulse

if [ "$UNINSTALL" = 1 ]; then
  systemctl disable --now draypulse 2>/dev/null || true
  rm -f "$UNIT" /usr/local/bin/draypulse
  systemctl daemon-reload
  echo "Đã gỡ DrayPulse. Dữ liệu vẫn còn ở $DATA (xoá tay nếu không cần)."
  exit 0
fi

DIR=$(cd "$(dirname "$0")" && pwd)
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Kiến trúc $(uname -m) chưa có sẵn trong gói này."; exit 1 ;;
esac
BIN="$DIR/draypulse-linux-$ARCH"
[ -f "$BIN" ] || BIN="$DIR/draypulse" # archive built by scripts/build.sh
[ -f "$BIN" ] || { echo "Không thấy file chạy draypulse cho $ARCH trong $DIR"; exit 1; }

# trước khi dừng dịch vụ: có lỗi thì bản đang chạy vẫn nguyên
# set_arg <cờ> <giá trị>: thay (hoặc thêm) một tham số trong $ARGS; giá trị
# trống = bỏ tham số.
set_arg() {
  ARGS=$(printf '%s\n' "$ARGS" | awk -v f="$1" -v v="$2" '{
    out = ""
    for (i = 1; i <= NF; i++) {
      n = $i; sub(/^--/, "-", n)
      if (n == "-" f) { i++; continue }
      if (index(n, "-" f "=") == 1) continue
      out = out " " $i
    }
    if (v != "") out = out " -" f " " v
    print substr(out, 2)
  }')
}
# get_arg <cờ>: giá trị hiện tại trong $ARGS
get_arg() {
  printf '%s\n' "$ARGS" | awk -v f="$1" '{
    for (i = 1; i <= NF; i++) {
      n = $i; sub(/^--/, "-", n)
      if (n == "-" f) print $(i + 1)
      else if (index(n, "-" f "=") == 1) print substr(n, length(f) + 3)
    }
  }' | tail -n 1
}

NEW=1
ARGS="-data $DATA -listen :8080 -syslog :514,:5514"
if [ -f "$UNIT" ]; then
  # chỉ đổi dòng ExecStart; mọi chỉnh sửa khác trong file được giữ nguyên
  OLD=$(sed -n 's|^ExecStart=/usr/local/bin/draypulse *||p' "$UNIT")
  case "$OLD" in
    ''|*\\) [ -z "$PORT$SYSLOG$TLS" ] || {
      echo "Không đọc được dòng ExecStart trong $UNIT. Hãy tự sửa file này, rồi chạy lại script không kèm tham số."; exit 1; } ;;
    *) ARGS=$OLD ;;
  esac
  NEW=0
fi
[ -z "$PORT" ] || set_arg listen ":$PORT"
case "$SYSLOG" in
  '') ;;
  off) set_arg syslog off ;;
  *) set_arg syslog "$(echo "$SYSLOG" | sed 's/^/:/; s/,/,:/g')" ;;
esac
case "$TLS" in
  auto) set_arg tls auto ;;
  off) set_arg tls ''; set_arg tls-cert ''; set_arg tls-key '' ;;
esac

echo "→ Cài $BIN vào /usr/local/bin/draypulse"
systemctl stop draypulse 2>/dev/null || true
install -m 0755 "$BIN" /usr/local/bin/draypulse

if ! id draypulse >/dev/null 2>&1; then
  echo "→ Tạo user hệ thống draypulse"
  useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin draypulse
fi
mkdir -p "$DATA"
chown draypulse:draypulse "$DATA"
chmod 0700 "$DATA"

if [ "$NEW" = 0 ]; then
  echo "→ Giữ dịch vụ $UNIT ($ARGS)"
  if [ -n "$PORT$SYSLOG$TLS" ]; then
    A="$ARGS" awk '/^ExecStart=/ { print "ExecStart=/usr/local/bin/draypulse " ENVIRON["A"]; next } { print }' "$UNIT" > "$UNIT.new"
    cat "$UNIT.new" > "$UNIT"
    rm -f "$UNIT.new"
  fi
else
  echo "→ Tạo dịch vụ $UNIT ($ARGS)"
  cat > "$UNIT" <<EOF
[Unit]
Description=DrayPulse – giám sát router DrayTek
After=network-online.target
Wants=network-online.target

[Service]
User=draypulse
Group=draypulse
Environment=TZ=Asia/Ho_Chi_Minh
ExecStart=/usr/local/bin/draypulse $ARGS
Restart=always
RestartSec=5
# ping thiết bị (ICMP) và cổng syslog < 1024 nếu cần
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$DATA

[Install]
WantedBy=multi-user.target
EOF
fi
PORT=$(get_arg listen); PORT=${PORT##*:}; PORT=${PORT:-8080}
SYSLOG=$(get_arg syslog | sed 's/[^0-9,]//g')
SCHEME=http
[ -z "$(get_arg tls)$(get_arg tls-cert)" ] || SCHEME=https

systemctl daemon-reload
systemctl enable --now draypulse
sleep 3
if ! systemctl is-active --quiet draypulse; then
  echo "DrayPulse không chạy được, xem log:"
  journalctl -u draypulse -n 30 --no-pager
  exit 1
fi

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "✓ DrayPulse $(/usr/local/bin/draypulse version | awk '{print $2}') đang chạy: $SCHEME://${IP:-<IP-máy-này>}:$PORT"
if [ -f "$DATA/setup-code.txt" ]; then
  echo "  Mã khởi tạo lần đầu: $(cat "$DATA/setup-code.txt")"
fi
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  echo
  echo "UFW đang bật. Mở cổng cho mạng LAN, ví dụ:"
  echo "  sudo ufw allow from 192.168.0.0/16 to any port $PORT proto tcp comment 'DrayPulse web'"
  [ -z "$SYSLOG" ] || echo "  sudo ufw allow from 192.168.0.0/16 to any port $SYSLOG proto udp comment 'DrayPulse syslog'"
fi
