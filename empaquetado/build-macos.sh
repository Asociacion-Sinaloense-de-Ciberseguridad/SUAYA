#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=1.8.0
ARCH=$(uname -m)
BUILD_DIR=${SUAYA_BUILD_DIR:-build}
APP="$BUILD_DIR/SUAYA.app"
TRABAJO=$(mktemp -d)
trap 'rm -rf "$TRABAJO"' EXIT
# Cualquier fallo aborta antes de crear el paquete. Nunca se genera un stub.
cargo build --release --locked -p suaya -p suaya-api
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
swiftc -swift-version 5 -O -parse-as-library -framework SwiftUI -framework AppKit \
    macos/SuayaApp.swift -o "$APP/Contents/MacOS/SUAYA"
cp "${CARGO_TARGET_DIR:-target}/release/suaya" "$APP/Contents/MacOS/suaya-engine"
# Marca: ícono de la aplicación y emblema de la interfaz, con herramientas del sistema.
ICONOS="$TRABAJO/AppIcon.iconset"
mkdir "$ICONOS"
for lado in 16 32 128 256 512; do
    sips -z "$lado" "$lado" marca/suaya-icono.png --out "$ICONOS/icon_${lado}x${lado}.png" >/dev/null
    sips -z $((lado * 2)) $((lado * 2)) marca/suaya-icono.png --out "$ICONOS/icon_${lado}x${lado}@2x.png" >/dev/null
done
iconutil -c icns "$ICONOS" -o "$APP/Contents/Resources/AppIcon.icns"
sips -Z 512 marca/suaya-emblema.png --out "$APP/Contents/Resources/emblema.png" >/dev/null
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>SUAYA</string>
<key>CFBundleIdentifier</key><string>com.joserangel.suaya</string>
<key>CFBundleVersion</key><string>$VERSION</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>SUAYA</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$APP/Contents/Info.plist"
"$APP/Contents/MacOS/suaya-engine" --version
file "$APP/Contents/MacOS/SUAYA"
# Firma local ad-hoc: no sustituye Developer ID ni notarización para distribución pública.
xattr -cr "$APP"
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
if [ "${SUAYA_DMG:-0}" = 1 ]; then
    STAGE="$TRABAJO/origen"
    mkdir "$STAGE"
    ditto --norsrc --noextattr "$APP" "$STAGE/SUAYA.app"
    codesign --verify --deep --strict "$STAGE/SUAYA.app"
    ln -s /Applications "$STAGE/Applications"
    # El ícono de la aplicación es también el del volumen al montar el DMG.
    cp "$APP/Contents/Resources/AppIcon.icns" "$STAGE/.VolumeIcon.icns"
    DMG="$BUILD_DIR/SUAYA-$VERSION-macos-$ARCH.dmg"
    hdiutil create -volname SUAYA -srcfolder "$STAGE" -ov -format UDRW "$TRABAJO/suaya-rw.dmg"
    MONTAJE="$TRABAJO/montaje"
    mkdir "$MONTAJE"
    hdiutil attach "$TRABAJO/suaya-rw.dmg" -nobrowse -noverify -noautoopen -mountpoint "$MONTAJE" >/dev/null
    # Bandera kHasCustomIcon (0x0400) en el FinderInfo de la raíz del volumen.
    xattr -wx com.apple.FinderInfo 0000000000000000040000000000000000000000000000000000000000000000 "$MONTAJE"
    hdiutil detach "$MONTAJE" >/dev/null || hdiutil detach -force "$MONTAJE" >/dev/null
    hdiutil convert "$TRABAJO/suaya-rw.dmg" -format UDZO -ov -o "$DMG"
    hdiutil verify "$DMG"
fi
