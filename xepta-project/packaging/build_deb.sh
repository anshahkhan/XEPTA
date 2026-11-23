#!/usr/bin/env bash
# Script to build Debian package (.deb) for XEPTA
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_DIR="$SCRIPT_DIR/build/xepta_1.0.0_amd64"

echo "[*] Preparing Debian package build directory: $BUILD_DIR"
rm -rf "$SCRIPT_DIR/build"
mkdir -p "$BUILD_DIR/DEBIAN"
mkdir -p "$BUILD_DIR/opt/xepta/backend"
mkdir -p "$BUILD_DIR/opt/xepta/frontend"
mkdir -p "$BUILD_DIR/usr/bin"
mkdir -p "$BUILD_DIR/usr/share/applications"

# Copy package control metadata
cp "$SCRIPT_DIR/debian/DEBIAN/control" "$BUILD_DIR/DEBIAN/"
cp "$SCRIPT_DIR/debian/usr/share/applications/xepta.desktop" "$BUILD_DIR/usr/share/applications/"
cp "$SCRIPT_DIR/debian/usr/bin/xepta" "$BUILD_DIR/usr/bin/"
chmod 755 "$BUILD_DIR/usr/bin/xepta"
chmod 755 "$BUILD_DIR/DEBIAN"

# Copy backend files
echo "[*] Bundling backend application..."
cp -r "$PROJECT_ROOT/backend/app" "$BUILD_DIR/opt/xepta/backend/"
cp "$PROJECT_ROOT/backend/main.py" "$BUILD_DIR/opt/xepta/backend/"
if [ -f "$PROJECT_ROOT/backend/config.example.json" ]; then
    cp "$PROJECT_ROOT/backend/config.example.json" "$BUILD_DIR/opt/xepta/backend/config.json"
fi

# Copy frontend build artifacts
echo "[*] Bundling frontend application..."
cp -r "$PROJECT_ROOT/frontend/app" "$BUILD_DIR/opt/xepta/frontend/"
cp -r "$PROJECT_ROOT/frontend/lib" "$BUILD_DIR/opt/xepta/frontend/"
cp "$PROJECT_ROOT/frontend/package.json" "$BUILD_DIR/opt/xepta/frontend/"
if [ -d "$PROJECT_ROOT/frontend/.next" ]; then
    cp -r "$PROJECT_ROOT/frontend/.next" "$BUILD_DIR/opt/xepta/frontend/"
fi

# Build Debian archive
echo "[*] Building Debian package with dpkg-deb..."
dpkg-deb --build --root-owner-group "$BUILD_DIR" "$SCRIPT_DIR/xepta_1.0.0_amd64.deb"

echo "[+] Successfully created: $SCRIPT_DIR/xepta_1.0.0_amd64.deb"
ls -lh "$SCRIPT_DIR/xepta_1.0.0_amd64.deb"
