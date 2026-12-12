#!/usr/bin/env bash
# Re-download the pinned front-end libraries into frontend/vendor/.
# npm verifies each tarball against the registry's integrity hash.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

( cd "$work" && npm pack --silent \
    chart.js@4.6.3 leaflet@1.9.4 globe.gl@2.46.2 sortablejs@1.15.2 \
    three-globe@2.45.7 @fontsource/source-sans-pro@5.3.1 >/dev/null
  for t in *.tgz; do mkdir -p "${t%.tgz}" && tar -xzf "$t" -C "${t%.tgz}"; done )

V=frontend/vendor
rm -rf "$V/chartjs" "$V/leaflet" "$V/globe" "$V/sortable" "$V/fonts/source-sans-pro"/*.woff2
mkdir -p "$V/chartjs" "$V/leaflet/images" "$V/globe/img" "$V/sortable" "$V/fonts/source-sans-pro"
p="$work/chart.js-4.6.3/package";      cp "$p/dist/chart.umd.min.js" "$p/LICENSE.md" "$V/chartjs/"
p="$work/leaflet-1.9.4/package";       cp "$p/dist/leaflet.js" "$p/dist/leaflet.css" "$p/LICENSE" "$V/leaflet/"
                                       cp "$p"/dist/images/* "$V/leaflet/images/"
p="$work/globe.gl-2.46.2/package";     cp "$p/dist/globe.gl.min.js" "$p/LICENSE" "$V/globe/"
p="$work/three-globe-2.45.7/package";  cp "$p"/example/img/{earth-night.jpg,earth-topology.png,night-sky.png} "$V/globe/img/"
p="$work/sortablejs-1.15.2/package";   cp "$p/Sortable.min.js" "$p/LICENSE" "$V/sortable/"
p="$work/fontsource-source-sans-pro-5.3.1/package"
cp "$p"/files/source-sans-pro-latin-{300-normal,400-normal,400-italic,700-normal}.woff2 "$p/LICENSE" "$V/fonts/source-sans-pro/"
echo "Vendored files updated; compare with frontend/vendor/VERSIONS.md:"
( cd "$V" && sha256sum chartjs/*.js leaflet/*.js leaflet/*.css globe/*.js globe/img/* sortable/*.js | cut -c1-16,65- )
