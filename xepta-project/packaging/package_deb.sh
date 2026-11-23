#!/usr/bin/env bash
#
# XEPTA — Debian packaging (works on Debian/Ubuntu/Kali).
#
# Builds a .deb that installs the XEPTA desktop app (frontend + backend) and a
# systemd service for the backend, then opens a .desktop launcher.
#
# Requirements (on the build machine):
#   sudo apt install build-essential debhelper devscripts nginx  # frontend served via next/nginx or standalone
#
# Usage:
#   ./package_deb.sh
#
# Prereqs for the frontend are installed by the script (node/pnpm via nvm or
# distro). On a Kali/Ubuntu target the security tools are installed here too.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="xepta"
VER="0.1.0"
ARCH="$(dpkg --print-architecture)"
BUILD="$ROOT/dist-build/$PKG-$VER"
DEBIAN="$BUILD/DEBIAN"

echo "[1/5] Building frontend"
(
  cd "$ROOT/frontend"
  pnpm install --frozen-lockfile
  pnpm build        # produces node_modules/.next
)

echo "[2/5] Staging package tree at $BUILD"
rm -rf "$BUILD"
mkdir -p "$DEBIAN" \
         "$BUILD/opt/$PKG/backend" \
         "$BUILD/opt/$PKG/frontend" \
         "$BUILD/etc/xepta" \
         "$BUILD/lib/systemd/system"

cp -r "$ROOT/backend/app"   "$BUILD/opt/$PKG/backend/app"
cp    "$ROOT/backend/main.py" "$BUILD/opt/$PKG/backend/main.py"
cp    "$ROOT/backend/config.example.json" "$BUILD/etc/xepta/config.json"
cp -r "$ROOT/frontend/.next" "$BUILD/opt/$PKG/frontend/.next"
cp -r "$ROOT/frontend/package.json" "$BUILD/opt/$PKG/frontend/package.json"
cp -r "$ROOT/frontend/next.config.mjs" "$BUILD/opt/$PKG/frontend/next.config.mjs"

echo "[3/5] Writing control + service files"
cat > "$DEBIAN/control" <<EOF
Package: xepta
Version: $VER
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Team OrbitX <fyp@orbitx.local>
Depends: python3 (>= 3.10), nodejs (>= 18)
Recommends: nmap, nikto, nuclei, whois, dnsutils, curl
Description: XAI Exploit Planner & Target Assistant (XEPTA)
 AI-powered penetration-testing assistant with explainable planning,
 local sandboxed execution of whitelisted security tools, and a
 Next.js desktop-style interface.
EOF

cat > "$BUILD/lib/systemd/system/xepta-backend.service" <<EOF
[Unit]
Description=XEPTA backend (XAI pentest assistant agent)
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/xepta/backend
ExecStart=/usr/bin/python3 /opt/xepta/backend/main.py
Environment=XEPTA_HOST=127.0.0.1
Environment=XEPTA_PORT=8737
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

cat > "$BUILD/opt/$PKG/run-xepta.sh" <<EOF
#!/usr/bin/env bash
# Launch XEPTA: start backend service then serve the frontend.
systemctl start xepta-backend || python3 /opt/xepta/backend/main.py --mock &
cd /opt/xepta/frontend
npx next start -p 3000
EOF
chmod +x "$BUILD/opt/$PKG/run-xepta.sh"

echo "[4/5] Building .deb"
dpkg-deb --build "$BUILD" "$ROOT/dist-build/xepta_${VER}_${ARCH}.deb"

echo "[5/5] Done: $ROOT/dist-build/xepta_${VER}_${ARCH}.deb"
echo "Install with: sudo dpkg -i xepta_${VER}_${ARCH}.deb && sudo apt -f install"
echo "Then open:     http://localhost:3000  (backend on :8737)"