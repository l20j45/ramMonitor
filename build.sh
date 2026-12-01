#!/bin/bash
# Compila RamMonitor.app (app nativa de la barra de menús)
set -euo pipefail
cd "$(dirname "$0")"

APP="RamMonitor.app"
BUNDLE_ID="com.danielr.rammonitor"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# Icono: se genera si no existe aún
if [ ! -f "Resources/AppIcon.icns" ]; then
    swiftc -O -swift-version 5 Tools/make_icon.swift -o /tmp/make_icon
    /tmp/make_icon AppIcon.iconset
    iconutil -c icns AppIcon.iconset -o AppIcon.icns
    mv AppIcon.icns Resources/AppIcon.icns
    rm -rf AppIcon.iconset
fi
cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>RamMonitor</string>
    <key>CFBundleDisplayName</key>
    <string>RamMonitor</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>RamMonitor</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSHumanReadableCopyright</key>
    <string>Gestor visual de memoria para macOS</string>
</dict>
</plist>
EOF

echo "Compilando…"
swiftc -O -swift-version 5 -target arm64-apple-macos13.0 Sources/main.swift \
    -o "$APP/Contents/MacOS/RamMonitor"

codesign --force --sign - "$APP" 2>/dev/null || true

# Instalador DMG (app + enlace a Aplicaciones)
STAGING=$(mktemp -d /tmp/rammonitor-dmg.XXXXXX)
cp -R "$APP" "$STAGING/"
ln -s /Applications "$STAGING/Applications"
DMG="RamMonitor.dmg"
rm -f "$DMG"
hdiutil create -volname "RamMonitor" -srcfolder "$STAGING" -ov -format UDZO "$DMG" > /dev/null
rm -rf "$STAGING"

echo "✔ Listo: $(pwd)/$APP y $(pwd)/$DMG"
echo "  Ejecuta: open \"$APP\""
echo "  Instala: open \"$DMG\"  (arrastra a Applications)"
