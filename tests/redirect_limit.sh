#!/bin/sh
# Server lokal yang mengalihkan (redirect) tanpa henti.
# import harus berhenti setelah beberapa pengalihan, bukan terus mengikuti.
BIN="$(pwd)/build/ctfforge"
T="$(mktemp -d)"

cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    rm -rf "$T"
}
trap cleanup EXIT

cat > "$T/srv.py" <<'EOF'
import http.server, sys

count = 0

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global count
        count += 1
        with open(sys.argv[1], "w") as f:
            f.write(str(count))
        self.send_response(302)
        self.send_header("Location", "/loop.zip")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), H)
with open(sys.argv[2], "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
EOF

echo 0 > "$T/count"
python3 "$T/srv.py" "$T/count" "$T/port" &
SRV=$!

i=0
while [ ! -s "$T/port" ]; do
    i=$((i + 1))
    [ "$i" -gt 50 ] && { echo "FAIL: server tidak siap"; exit 1; }
    sleep 0.1
done
PORT="$(cat "$T/port")"

mkdir -p "$T/work"
cd "$T/work" || exit 1
export XDG_DATA_HOME="$T/data"
timeout 60 "$BIN" import "http://127.0.0.1:$PORT/loop.zip" >/dev/null 2>&1
RC=$?

N="$(cat "$T/count")"
echo "Jumlah request ke server: $N (exit program: $RC)"

[ "$RC" -ne 0 ] || { echo "FAIL: import seharusnya gagal"; exit 1; }
[ "$N" -le 20 ] || { echo "FAIL: terlalu banyak pengalihan diikuti ($N)"; exit 1; }

echo "Test redirect limit... PASSED"
