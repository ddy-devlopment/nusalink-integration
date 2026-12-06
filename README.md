# NusaLink VPN Integration

Installer integrasi panel untuk **VPS fresh yang sudah terpasang vendor VPN**.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**Status: release candidate. Fresh-node live acceptance belum selesai dan sales
tetap disabled.** Distribusi via GitHub tidak mengubah status acceptance.

## Instalasi 1x Command (Quickstart)

Release publik terbaru: [rc-5f69588aaeb40b8e](https://github.com/ddy-devlopment/nusalink-integration/releases/tag/rc-5f69588aaeb40b8e).
Jalankan sebagai `root` **setelah OS + script vendor fresh yang kompatibel terpasang**.
Command di bawah mendeteksi otomatis IPv4 global VPS, membuat UUID node baru,
mengecek/memasang prasyarat OS (`--ensure-deps`), menjalankan `preflight` + `install`,
menunggu aktivasi selesai, lalu mencetak JSON `status` beserta `nodeRegistration`
(`host`, `nodeId`, `machineId`, `sshHostKeyFingerprint`) untuk didaftarkan ke panel.

```sh
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/ddy-devlopment/nusalink-integration/releases/download/rc-5f69588aaeb40b8e/install.sh \
  -o /root/nusalink-install.sh && \
printf '%s  %s\n' b5a8e20fce86dbde71bfe5b5e8f3e2139fb4b6ebe5890e25d5a59b980998c05a /root/nusalink-install.sh | sha256sum --check - && \
bash /root/nusalink-install.sh quickstart \
  --ensure-deps \
  --backup-recipient 'BASE64_X25519_PUBLIC_KEY' \
  --panel-ssh-key 'ssh-ed25519 PANEL_PUBLIC_KEY'
```

Enam aset release telah diunduh ulang tanpa autentikasi dan seluruh checksum cocok.
Alur bootstrap download/cache → `status` juga lulus pada container kosong.
Ini bukan bukti pemasangan live fresh. Tag di atas menunjuk source release yang
dibekukan; dokumentasi branch `main` dapat lebih baru.

- Kedua *public key* bersifat tetap dan dapat dipakai ulang di semua VPS baru.
  **Private key backup tetap off-node; private key SSH panel tetap di host panel.**
- Jika VPS memiliki lebih dari satu IPv4 global, tambahkan `--host <IPV4_VPS>`.
- Mode interaktif/bertahap tetap didukung penuh:

```sh
bash /root/nusalink-install.sh configure
bash /root/nusalink-install.sh preflight
bash /root/nusalink-install.sh install
bash /root/nusalink-install.sh status
```

Pada `configure` interaktif, IPv4 VPS tunggal otomatis terdeteksi sebagai nilai
default (cukup tekan **Enter**), dan UUID node otomatis dibuat jika dikosongkan.
Settings disimpan root-only mode `0600` di `/root/integration-settings.json`.

`preflight` harus berhasil sebelum `install`. Installer melakukan preflight lagi,
menyimpan encrypted baseline, lalu menjalankan unit systemd
`nusalink-integration-install`. Gunakan `status` untuk membaca hasil durable.
Status `submitted` bukan `activated`. Disconnect, error, atau stage yang sudah
ada bukan izin replay: periksa `status` dan receipt yang dipertahankan.

## Prasyarat dan cakupan

- Linux/systemd/root, Python 3.10–3.12 (`python3-cryptography`, `curl`, `cron`, `at`
  — otomatis dipastikan oleh `--ensure-deps` pada Ubuntu/Debian).
- OS/vendor dipasang owner terlebih dahulu; profil vendor harus cocok dengan pin
  source/config/layout installer. Vendor lain ditolak oleh preflight.
- Timezone WIB tetap, misalnya `Asia/Jakarta`.
- Belum ada akun VPN pelanggan; admin SSH existing dipertahankan.

Integrasi memasang SSH forced-command bridge, quota/expiry/IP limiter, penyesuaian
proxy source, dan backup state v4 terenkripsi. Direktori runtime kompatibilitas
tetap `/root/nusalink-lab`; itu nama path, bukan identitas atau data lab.
Original vendor dan journal disimpan untuk recovery. Menu vendor dipertahankan,
hourly reboot yang dikenali dinonaktifkan, dan tidak ada reboot otomatis installer.

Setelah `activated`: registrasikan node baru di panel memakai nilai `nodeRegistration`
(`host`, `nodeId`, `sshHostKeyFingerprint`), jalankan acceptance create/renew/repair/revoke,
quota/expiry/limit/transport, backup/delivery dan persistence sebelum owner mengaktifkan sales.
Backup v4 mencakup state integrasi, bukan OS atau database/key panel.

## Isi publik dan data runtime

Repo/release tidak membawa database panel, akun/credential pelanggan, secrets,
private keys, backup, receipt operasi, atau fixture historis. Pengaturan target
dibuat pada VPS tujuan. **Data runtime setelah instalasi dapat mengandung secrets**
dan harus tetap privat; jangan mengunggah `/root/nusalink-lab` atau stage ke repo.

Engine vendor disimpan byte-identical agar pin dan transform yang ditinjau tetap
valid. Adapter meniadakan pengiriman notifikasi credential pada jalur managed;
raw engine bukan entrypoint pengguna. Lihat `THIRD_PARTY.md`.

## Build lokal

```sh
python3 tools/audit.py
python3 tools/build.py --repository OWNER/nusalink-integration
```

Hasil di `dist/`: archive content-addressed, checksum archive/manifest,
`install.sh`, `release.json`, dan daftar SHA256. Semua aset tersebut diunggah ke
tag release yang dicetak build. Build tidak mengunggah, menginstal atau menyentuh VPS.
Repo menggunakan LF untuk menjaga hash lintas Windows/Linux. Build menolak
aset existing; simpan setiap candidate di direktori output baru bila perlu.

## Verifikasi lokal

Suite portable memakai container Linux network-none. Uji fresh fixture menguji
publication, rollback setelah kegagalan, crypto backup v4, deteksi otomatis IPv4,
quickstart non-interaktif/anti-replay, dan admin-key retention.
Fixture sintetis bukan bukti live acceptance pada vendor fresh.
