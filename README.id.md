# YARA Registry Scanner

[![CI](https://github.com/InfraSecID/yara-registry-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/InfraSecID/yara-registry-scanner/actions/workflows/ci.yml)
[![Go 1.22](https://img.shields.io/badge/Go-1.22-00ADD8?logo=go&logoColor=white)](https://go.dev/doc/go1.22)
[![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/release/python-3110/)
[![YARA 4.x](https://img.shields.io/badge/YARA-4.x-6A1B9A)](https://virustotal.github.io/yara/)
[![Docker](https://img.shields.io/badge/Docker-27-2496ED?logo=docker&logoColor=white)](https://docs.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/security-policy-red.svg)](SECURITY.md)

Layanan webhook registry yang menarik image container, mengekstrak
filesystem-nya **tanpa mengeksekusinya**, lalu memindai setiap file reguler
dengan YARA. Dibangun dengan Go 1.22, `github.com/hillu/go-yara/v4`, Docker SDK,
dan Prometheus. Pemindaian berjalan asinkron: webhook mengembalikan `202`,
kemudian worker pool terbatas melakukan scan.

> **Bukan sandbox.** Ekstraksi melewati symlink, hardlink, dan device node,
> tetapi libyara tetap memproses byte dari penyerang. Jalankan di host khusus,
> pasang aturan sebagai read-only, dan anggap Docker socket setara root host.
> Baca [SECURITY.md](SECURITY.md).

Dokumen ini adalah versi Bahasa Indonesia yang berdiri sendiri. Versi Inggris
tersedia di [README.md](README.md).

---

## 1. Ringkasan

Saat CI melakukan push image, registry (atau relay kecil) mengirim webhook
bertanda tangan. Scanner akan:

1. memverifikasi HMAC-SHA256 dengan perbandingan waktu-konstan;
2. memvalidasi repository dan tag sesuai tata bahasa Docker;
3. memasukkan referensi image ke antrean worker terbatas;
4. menarik image lewat Docker daemon dan menyimpannya sebagai tar;
5. men-spool setiap layer ke file temp privat, membaca manifest, dan menerapkan
   layer dari bawah ke atas sambil menghormati whiteout;
6. menelusuri rootfs dan memindai file reguler dengan aturan YARA terkompilasi;
7. mencatat metrik Prometheus, log verdict terstruktur, dan opsional mengirim
   callback.

Image tidak pernah dijalankan.

## 2. Fitur

- **Webhook bertanda tangan** — `X-Registry-Signature: sha256=<hex>` atas body
  mentah, dibandingkan dengan `hmac.Equal`. Batas body 1 MiB dan maksimum 50
  event diterapkan sebelum pekerjaan diantrekan.
- **Pekerjaan asinkron terbatas** — jumlah worker dan kedalaman antrean dapat
  dikonfigurasi; kelebihan beban menghasilkan `503` + `Retry-After`, bukan
  goroutine tanpa batas.
- **Ekstraksi layer aman** — path absolut dan `..` ditolak, batas entri/byte,
  symlink/hardlink/device dilewati, file `0644`, direktori `0755`.
- **Timeout YARA per file** — default 30 detik, ditegakkan libyara.
- **Verdict deterministik** — match diurutkan berdasarkan file dan aturan;
  setiap match membawa `severity` dan `description`.
- **Metrik Prometheus** — total scan per verdict, durasi, file, match per
  aturan/severity, dan error dengan label `reason` terbatas.
- **Container diperkeras** — UID numerik non-root `65532`, root filesystem
  read-only, `cap_drop: ALL`, `no-new-privileges`, aturan read-only,
  healthcheck.
- **Aturan dapat diuji** — lima aturan dengan metadata lengkap, fixture aman,
  dan harness Python 3.11.

## 3. Arsitektur

```text
push registry
      │
      ▼
POST /webhook ── HMAC + validasi ── 202 Accepted
      │
      ▼
antrean terbatas (SCAN_QUEUE_SIZE)
      │
      ▼
worker pool (SCAN_WORKERS)
      │
      ├── docker pull + docker save
      ├── spool layer ── urutan manifest ── whiteout
      ├── walk rootfs (lewati link/device/file besar)
      ├── YARA ScanFileDescriptor (30s/file)
      └── verdict ── log / metrik / callback opsional
```

| Komponen | Paket | Tanggung jawab |
| --- | --- | --- |
| HTTP | `cmd/scanner` | Konfigurasi, route, readiness, graceful shutdown |
| Webhook | `internal/webhook` | HMAC, validasi, antrean, callback |
| Orkestrasi | `internal/scanner` | Pull, ekstraksi, walk, verdict |
| YARA | `internal/scanner/yara.go` | Kompilasi, include sandbox, scan |
| Ekstraksi | `internal/scanner/extract.go` | Keamanan tar/layer |
| Observability | `internal/metrics`, `internal/logger` | Prometheus, `slog` JSON |

Struktur repositori:

```text
yara-registry-scanner/
├── .github/
│   ├── dependabot.yml
│   └── workflows/
│       ├── ci.yml
│       └── security.yml
├── cmd/scanner/main.go
├── internal/
│   ├── logger/logger.go
│   ├── metrics/{metrics.go,metrics_test.go}
│   ├── scanner/{extract.go,extract_test.go,scanner.go,yara.go}
│   └── webhook/{handler.go,handler_http_test.go,handler_test.go}
├── infra/
│   ├── grafana/dashboards/scanner-overview.json
│   ├── grafana/provisioning/dashboards/scanner.yml
│   ├── grafana/provisioning/datasources/prometheus.yml
│   └── prometheus/prometheus.yml
├── rules/{crypto_wallet_stealer,cryptominer,reverse_shell,suspicious_packer,webshell}.yar
├── tests/fixtures/{README.md,benign/hello.txt,suspicious/fake_miner.txt,suspicious/fake_webshell.php}
├── tests/harness/{requirements.txt,scan_test.py}
├── .dockerignore
├── .env.example
├── .gitignore
├── CONTRIBUTING.md
├── DEVELOPMENT.md
├── Dockerfile
├── docker-compose.yml
├── go.mod
├── go.sum
├── LICENSE
├── Makefile
├── README.id.md
├── README.md
└── SECURITY.md
```

## 4. Mulai cepat

Prasyarat: Docker Engine 24+ dengan daemon yang dapat diakses; Go 1.22,
`pkg-config`, dan header libyara 4.3+ untuk pengembangan lokal; Python 3.11 dan
`yara-python` untuk pengujian aturan.

```bash
git clone https://github.com/InfraSecID/yara-registry-scanner.git
cd yara-registry-scanner

cp .env.example .env
# Wajib: isi WEBHOOK_SECRET, BOOTSTRAP_ADMIN_PASSWORD, dan
# GRAFANA_ADMIN_PASSWORD dengan nilai acak yang unik (`openssl rand -hex 32`).
# DOCKER_GID harus sama dengan grup socket host:
echo "DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)" >> .env

docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Compose menolak start jika secret wajib belum diisi. Password admin awal harus
16-72 karakter. Username admin awal adalah `BOOTSTRAP_ADMIN_USERNAME`
(default `admin`), dengan password dari `BOOTSTRAP_ADMIN_PASSWORD`. Jaga file
`.env` agar tetap privat dan jangan masukkan ke version control.

| Endpoint | Fungsi |
| --- | --- |
| `GET /` | Dashboard keamanan (perlu login) |
| `GET /login` | Login akun lokal |
| `POST /webhook` | Event push bertanda tangan |
| `GET /health` | Liveness |
| `GET /ready` | Readiness (ping Docker + aturan termuat) |
| `GET /metrics` | Eksposisi Prometheus (Compose hanya bind ke loopback) |

### Membuka layanan

Setelah `docker compose up -d --build`, buka URL berikut dari browser di mesin
yang menjalankan Docker:

| Layanan | URL | Akses |
| --- | --- | --- |
| Dashboard scanner | [http://localhost:8080/](http://localhost:8080/) | Login sebagai `BOOTSTRAP_ADMIN_USERNAME` (default `admin`) dengan `BOOTSTRAP_ADMIN_PASSWORD` dari `.env`. Role: admin, operator, viewer. |
| Registry | [http://localhost:5000/v2/](http://localhost:5000/v2/) | Docker Registry API (mengembalikan `{}` jika sehat), bukan dashboard web. Tidak ada username/password Registry atau TLS. |
| Prometheus | [http://localhost:9090](http://localhost:9090) | Tidak memakai login; Compose hanya memublikasikan port ke loopback. |
| Grafana | [http://localhost:3000](http://localhost:3000) | Username: `admin`. Password: `GRAFANA_ADMIN_PASSWORD` dari `.env`. |

### Tangkapan layar

![Dashboard Keamanan](docs/images/Security%20Dashboard.png)

![Prometheus](docs/images/prometheus.png)

![Grafana](docs/images/grafana.png)

Dashboard mendukung akun lokal dan OIDC opsional. Isi `OIDC_ISSUER`,
`OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, dan `OIDC_CALLBACK_URL` secara lengkap
untuk mengaktifkan SSO; akun OIDC baru mendapat role viewer sampai diubah admin.
Admin dapat membuat akun lokal, mengatur role, menonaktifkan akun, atau mereset
password. Menonaktifkan akun atau mereset password akan mencabut semua sesi aktif
akun tersebut. Operator dapat mengirim pemindaian; viewer dapat melihat dan
mengunduh laporan.

Pemindaian menjalankan YARA dan Trivy untuk kerentanan OS/library,
misconfiguration, secret, dan lisensi. Trivy mengunduh serta memperbarui
database kerentanan resminya bila diperlukan; cache disimpan di volume Docker.
Pemindaian pertama memerlukan akses Internet keluar. Temuan secret hanya
menyimpan metadata rule/lokasi, bukan nilai secret. Laporan HTML, JSON, dan
SARIF tersedia untuk pengguna yang sudah login.

Compose mengikat port publikasi ke `127.0.0.1`. Jika Docker berjalan di host
remote atau workspace remote/container VS Code, teruskan port `8080`, `5000`,
`9090`, dan `3000` melalui VS Code atau gunakan reverse proxy tepercaya.
Batasi akses Docker socket dan allowlist registry; jangan paparkan Registry atau
Prometheus tanpa autentikasi ke jaringan yang tidak tepercaya.

Jika Docker berjalan di host remote atau workspace remote/container VS Code,
`localhost` harus mengacu ke host Docker tersebut. Teruskan port `8080`, `5000`,
`9090`, dan `3000` melalui VS Code, atau gunakan alamat host yang dapat
dijangkau.

Uji cepat:

```bash
curl -fsS http://localhost:8080/health
curl -fsS http://localhost:8080/metrics | grep yara_

BODY='{"events":[{"action":"push","target":{"repository":"library/alpine","tag":"3.19"}}]}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$WEBHOOK_SECRET" -hex | awk '{print $2}')
curl -i -X POST http://localhost:8080/webhook \
  -H "Content-Type: application/json" \
  -H "X-Registry-Signature: sha256=$SIG" \
  --data "$BODY"
```

Respons yang diharapkan: `202 Accepted`, lalu percobaan scan muncul di log. Jika
daemon tidak dapat menjangkau registry, scan gagal secara tertutup dan
menaikkan `yara_scan_errors_total{reason="extract_failed"}`.

## 5. Konfigurasi

Semua konfigurasi melalui environment; tidak ada file konfigurasi.

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `PORT` | `8080` | Port HTTP |
| `WEBHOOK_SECRET` | *(wajib di Compose)* | Secret HMAC webhook registry |
| `BOOTSTRAP_ADMIN_USERNAME` | `admin` | Username admin lokal pertama |
| `BOOTSTRAP_ADMIN_PASSWORD` | *(wajib, 16-72 karakter)* | Password admin pertama; disimpan sebagai hash bcrypt setelah setup |
| `DATABASE_PATH` | `/data/scanner.db` | SQLite untuk pengguna, sesi, scan, dan audit |
| `TRIVY_PATH` | `/usr/local/bin/trivy` | Lokasi executable Trivy |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | Cache database kerentanan Trivy yang persisten |
| `REGISTRY_ALLOWLIST` | `registry:5000` | Daftar host[:port] registry yang dipisahkan koma untuk scan manual |
| `COOKIE_SECURE` | `false` | Set `true` di belakang HTTPS agar cookie sesi hanya lewat HTTPS |
| `OIDC_ISSUER` | *(kosong)* | Issuer OIDC opsional; isi bersama variabel OIDC lainnya |
| `OIDC_CLIENT_ID` | *(kosong)* | Client ID OIDC |
| `OIDC_CLIENT_SECRET` | *(kosong)* | Client secret OIDC |
| `OIDC_CALLBACK_URL` | *(kosong)* | URL callback OIDC yang persis |
| `YARA_RULES_PATH` | `./rules` | Direktori aturan yang dikompilasi saat startup |
| `TEMP_DIR` | `/tmp/scans` | Direktori kerja per scan |
| `MAX_FILE_SIZE_MB` | `100` | File lebih besar dilewati |
| `MAX_EXTRACT_SIZE_MB` | `4096` | Total byte ekstraksi per image |
| `SCAN_WORKERS` | `2` | Scan paralel (1–64) |
| `SCAN_QUEUE_SIZE` | `100` | Job menunggu (1–10000) |
| `SCAN_TIMEOUT` | `15m` | Batas waktu seluruh image |
| `YARA_SCAN_TIMEOUT` | `30s` | Batas waktu YARA per file |
| `REGISTRY_HOST` | `registry:5000` di Compose | Prefiks repository dari webhook |
| `CALLBACK_URL` | *(kosong)* | URL callback verdict |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

Layanan menolak start jika kredensial admin awal hilang/lemah, konfigurasi OIDC
tidak lengkap, nilai numerik di luar rentang, `YARA_SCAN_TIMEOUT > SCAN_TIMEOUT`,
atau `REGISTRY_HOST` mengandung skema, path, atau spasi.

## 6. Kontrak webhook

Header:

```text
Content-Type: application/json
X-Registry-Signature: sha256=<hex HMAC dari body mentah>
```

Payload (bentuk event Docker distribution):

```json
{
  "events": [
    {
      "action": "push",
      "target": {
        "repository": "team/app",
        "tag": "v1.2.3",
        "digest": "sha256:..."
      }
    }
  ]
}
```

| Kondisi | Respons |
| --- | --- |
| Tanda tangan valid, minimal satu push masuk antrean | `202` |
| Tanda tangan salah/kosong | `401` |
| Body > 1 MiB | `413` |
| Lebih dari 50 event | `413` |
| JSON/schema salah atau hanya referensi tidak valid | `400` |
| Antrean penuh | `503` + `Retry-After: 5` |
| Bukan POST | `405` |

Hanya `action == "push"` yang diproses. Nama repository harus mengikuti tata
bahasa distribution (huruf kecil, pemisah `_`/`.`/`-`); tag harus cocok dengan
`[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`. Digest belum dipakai sebagai referensi
pull pada versi ini; tag divalidasi lalu digunakan.

## 7. Aturan YARA

| Aturan | Severity | Mendeteksi |
| --- | --- | --- |
| `Cryptominer_XMRig` | high | Nama miner + penanda stratum/RandomX/donasi |
| `Webshell_PHP_Eval` | critical | Input superglobal PHP ke eval/assert/exec |
| `Reverse_Shell_OneLiner` | critical | `bash /dev/tcp`, `nc -e`, socket Python/Perl, socat |
| `Suspicious_UPX_Packer` | medium | Magic UPX + nama section |
| `Crypto_Wallet_Stealer` | high | Kumpulan wallet/keystore + bahasa eksfiltrasi |

Setiap aturan memiliki `author`, `description`, `severity`, dan `reference`
(ditambah `date` dan `license`). Aturan dikompilasi saat startup; aturan tidak
valid menggagalkan startup, bukan diam-diam memakai subset. `include` hanya
boleh membaca file reguler yang berada di dalam `YARA_RULES_PATH` setelah
resolusi symlink, maksimum 1 MiB per file.

Untuk menambah aturan:

1. buat `rules/nama_aturan.yar` dengan metadata wajib;
2. tambahkan fixture aman di `tests/fixtures/suspicious/` dan dokumentasikan di
   `tests/fixtures/README.md`;
3. perbarui `EXPECTED_MATCHES` di `tests/harness/scan_test.py`;
4. jalankan `make rules-test`;
5. pastikan fixture benign tetap bersih.

## 8. Pipeline dan batas

`PullAndExtract` memakai `ImagePull` (termasuk mendekode error daemon yang
dikirim di dalam stream) lalu `ImageSave`. Tar luar dibaca sekali:

- `manifest.json` dibatasi 8 MiB;
- maksimum 4096 entri luar dikunjungi;
- setiap `*/layer.tar` di-spool ke file `os.CreateTemp` di direktori privat —
  nama anggota tar tidak pernah dipakai sebagai path filesystem;
- layer diterapkan sesuai **urutan manifest**, bukan urutan arsip;
- maksimum 512 layer per image.

Setiap layer dibaca dua kali. Pass pertama menerapkan whiteout `.wh.` (termasuk
`.wh..wh..opq`) agar konten layer bawah hilang sebelum layer baru diterapkan.
Pass kedua hanya mengekstrak direktori dan file reguler. Symlink, hardlink,
character/block device, FIFO, dan socket dilewati. Path dinormalisasi ke bentuk
slash dan ditolak jika absolut atau keluar dari root setelah `path.Clean` dan
`filepath.Rel`.

Batas: `MAX_EXTRACT_SIZE_MB` mencakup byte layer yang di-spool dan byte file
yang diekstrak; anggaran entri `4096 × 512`. File kosong, file melebihi
`MAX_FILE_SIZE_MB`, dan entri tak terbaca dihitung sebagai skipped. Maksimum
1000 match disimpan di memori dan callback; `total_matches` tetap melaporkan
jumlah penuh dan `matches_truncated` diisi, sehingga banjir match tidak
menghabiskan memori.

## 9. Metrik dan alerting

| Metrik | Tipe | Label |
| --- | --- | --- |
| `yara_scans_total` | counter | `image`, `verdict` |
| `yara_scan_duration_seconds` | histogram | `image` |
| `yara_files_scanned_total` | counter | `image` |
| `yara_matches_total` | counter | `rule`, `severity` |
| `yara_scan_errors_total` | counter | `reason` |

Nilai label dipotong dan difilter untuk membatasi kardinalitas dan mencegah nama
image dari penyerang membengkakkan Prometheus. Alasan error adalah himpunan
tetap (`extract_failed`, `scan_timeout`, `yara_file_scan`, `scan_failed`,
`webhook_invalid_signature`, `webhook_queue_full`, dan lainnya).

Stack compose menyediakan Prometheus di `:9090` dan Grafana di `:3000`. Akses
anonim Grafana dimatikan; password admin berasal dari environment. Dashboard
`infra/grafana/dashboards/scanner-overview.json` menampilkan laju scan per
verdict, durasi P99, aturan teratas, dan error per alasan.

## 10. Callback verdict

Isi `CALLBACK_URL` untuk menerima JSON `ScanResult`:

```json
{
  "image": "registry:5000/team/app:v1.2.3",
  "scan_id": "1d68a7da767b7783",
  "verdict": "suspicious",
  "matches": [
    {
      "rule": "Webshell_PHP_Eval",
      "namespace": "webshell",
      "severity": "critical",
      "description": "PHP webshell executing request superglobals via eval/assert/system-style sinks",
      "file": "var/www/html/shell.php",
      "strings": [{"identifier": "$eval_post", "offset": 166, "data": "eval($_POST"}]
    }
  ],
  "files_scanned": 1234,
  "files_skipped": 7,
  "bytes_scanned": 45678901,
  "total_matches": 1,
  "duration_ms": 8123,
  "started_at": "2026-12-06T04:44:08Z",
  "finished_at": "2026-12-06T04:44:16Z"
}
```

Callback harus memakai `http`/`https`, memiliki host, dan tidak menyertakan
kredensial. Redirect tidak diikuti, timeout 10 detik, dan body ditandatangani
dengan `X-Scanner-Signature: sha256=<hex>` memakai `WEBHOOK_SECRET`. Kegagalan
callback dicatat tanpa body URL dan menaikkan
`yara_scan_errors_total{reason="callback_failed"}`; worker tidak berhenti.

## 11. Pengembangan dan pengujian

```bash
# Dependensi build Debian/Ubuntu
sudo apt-get install -y pkg-config libyara-dev

# Pemeriksaan Go
go mod download
gofmt -l .
go vet ./...
go test ./... -race -count=1

# Harness aturan
python3 -m pip install -r tests/harness/requirements.txt
python3 tests/harness/scan_test.py tests/fixtures --rules-dir rules --verify

# Container
docker build -t yara-registry-scanner:local .
```

`go test` mencakup traversal path, symlink, whiteout, batas byte, verifikasi
HMAC, dan injeksi referensi. Harness Python gagal jika ada match yang hilang
**atau tak terduga**, sehingga aturan yang terlalu luas langsung terdeteksi. CI
juga menjalankan `go vet`, `govulncheck`, build Docker, dan Trivy.

Fixture bersifat eksplisit aman: tidak ada exploit yang berfungsi, binary miner,
atau endpoint yang dapat dijangkau.

## 12. Pengerasan deployment

- Gunakan `WEBHOOK_SECRET` minimal 32 byte acak; rotasi berkala dan tolak secret
  kosong di produksi.
- Pasang TLS di depan layanan; batasi `/metrics` ke jaringan monitoring.
- Pertahankan `rules/` read-only dan berversi; setiap perubahan bersifat
  security-relevant.
- Jalankan container dengan flag pengerasan compose yang tersedia. Jangan
  tambahkan `privileged`, host network, atau capability ekstra.
- Docker socket memberikan efektif root host. Utamakan Docker context khusus
  atau socket proxy dengan allowlist API; lihat [SECURITY.md](SECURITY.md).
- Batasi penggunaan disk: `TEMP_DIR` pada tmpfs/volume khusus yang cukup untuk
  satu image per worker. Direktori scan dihapus pada sukses maupun gagal, tetapi
  proses yang dibunuh paksa dapat meninggalkan data.
- Pantau `yara_scan_errors_total` dan respons antrean penuh; error berkepanjangan
  berarti build berjalan tanpa pemindaian.

## 13. Lisensi

MIT — lihat [LICENSE](LICENSE). YARA sendiri berlisensi BSD-3-Clause; base image
dan dependensi lain mengikuti lisensinya masing-masing.
