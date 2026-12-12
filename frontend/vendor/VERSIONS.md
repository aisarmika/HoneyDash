# Vendored third-party files

Served locally so the dashboard works offline and the Content-Security-Policy can be
`script-src 'self'`. Fetched with `npm pack` (registry integrity verified); update by
re-running `scripts/vendor.sh` and checking the hashes below.

| File | Package | Licence | SHA-256 |
| --- | --- | --- | --- |
| `chartjs/chart.umd.min.js` | chart.js 4.6.3 | MIT | `aa7281a46b2bee72…` |
| `leaflet/leaflet.js` | leaflet 1.9.4 | BSD-2-Clause | `db49d009c841f5ca…` |
| `leaflet/leaflet.css` | leaflet 1.9.4 | BSD-2-Clause | `a783710282418482…` |
| `globe/globe.gl.min.js` | globe.gl 2.46.2 (bundles three.js) | MIT | `2c3e445c04d12121…` |
| `globe/img/earth-night.jpg` | three-globe 2.45.7 example image (NASA) | MIT / public domain | `355ab23dd1323315…` |
| `globe/img/earth-topology.png` | three-globe 2.45.7 example image | MIT | `839b12da2e4dd346…` |
| `globe/img/night-sky.png` | three-globe 2.45.7 example image | MIT | `7e1d5e780301e3a3…` |
| `sortable/Sortable.min.js` | sortablejs 1.15.2 | MIT | `ca68430703c4f596…` |
| `fonts/source-sans-pro/*.woff2` | @fontsource/source-sans-pro 5.3.1 | OFL-1.1 | `(4 files)` |

## Kept from the AdminLTE 3.2.0 bundle

The template's demo pages, docs, build sources, sample images and unused plugins were
removed; only the files the pages load are kept, under `dist/` and `plugins/`:

| File | Package | Licence |
| --- | --- | --- |
| `dist/css/adminlte.min.css`, `dist/js/adminlte.min.js` | AdminLTE 3.2.0 | MIT |
| `plugins/jquery/jquery.min.js` | jQuery 3.6.0 | MIT |
| `plugins/bootstrap/js/bootstrap.bundle.min.js` | Bootstrap 4.6.1 (with Popper) | MIT |
| `plugins/chart.js/Chart.min.js` | Chart.js 2.9.4 (reports and public pages) | MIT |
| `plugins/datatables*/…` | DataTables 1.11.4 + Bootstrap 4 integration | MIT |
| `plugins/fontawesome-free/…` | Font Awesome Free 5.15.4 | CC BY 4.0 / OFL-1.1 / MIT |
