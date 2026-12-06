# NusaLink VPN Integration

Installer integrasi panel untuk **VPS fresh yang sudah terpasang vendor VPN**.
Repo ini terpisah dari aplikasi panel/PPOB. Paket hanya berisi source integrasi,
enam engine vendor yang dipin hash, dan template pengaturan.

**Status: release candidate. Fresh-node live acceptance belum selesai dan sales
tetap disabled.** Distribusi via GitHub tidak mengubah status acceptance.

## Instalasi dari GitHub Releases

Gunakan command bertag versi yang dicetak oleh `python3 tools/build.py --repository OWNER/nusalink-integration`.
Command mengunduh `install.sh` dari release yang sama; script memverifikasi
SHA256 archive, manifest, dan setiap payload sebelum memanggil installer.
Tidak memakai `latest` yang berubah tanpa pin. Paket diunduh langsung oleh VPS,
jadi tidak perlu transfer archive dari laptop.

```sh
# OWNER dan TAG diganti dengan nilai release yang dipublikasikan.
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/OWNER/nusalink-integration/releases/download/TAG/install.sh \
  -o /root/nusalink-install.sh
bash /root/nusalink-install.sh configure
bash /root/nusalink-install.sh preflight
bash /root/nusalink-install.sh install
bash /root/nusalink-install.sh status
```

`configure` meminta IPv4 VPS, UUID node baru, public key X25519 untuk backup, dan
public key Ed25519 koneksi panel. UUID boleh dikosongkan agar dibuat baru.
Settings disimpan root-only mode 0600 di `/root/integration-settings.json`.
Private key backup tetap off-node; private key SSH panel tetap di host panel.
Jangan memasukkan private key dalam prompt public key.

`preflight` harus berhasil sebelum `install`. Installer melakukan preflight lagi,
menyimpan encrypted baseline, lalu menjalankan unit systemd
`nusalink-integration-install`. Gunakan `status` untuk membaca hasil durable.
Status `submitted` bukan `activated`. Disconnect, error, atau stage yang sudah
ada bukan izin replay: periksa status dan receipt yang dipertahankan.

## Prasyarat dan cakupan

- Linux/systemd/root, Python 3.10–3.12 dan `python3-cryptography`, curl, cron, at.
- OS/vendor dipasang owner terlebih dahulu; profil vendor harus cocok dengan pin
  source/config/layout installer. Vendor lain ditolak oleh preflight.
- Timezone WIB tetap, misalnya `Asia/Jakarta`.
- Belum ada akun VPN pelanggan; admin SSH existing dipertahankan.

Integrasi memasang SSH forced-command bridge, quota/expiry/IP limiter, penyesuaian
proxy source, dan backup state v4 terenkripsi. Direktori runtime kompatibilitas
tetap `/root/nusalink-lab`; itu nama path, bukan identitas atau data lab.
Original vendor dan journal disimpan untuk recovery. Menu vendor dipertahankan,
hourly reboot yang dikenali dinonaktifkan, dan tidak ada reboot otomatis installer.

Setelah `activated`: registrasikan node baru di panel, pin SSH host key baru,
jalankan acceptance create/renew/repair/revoke, quota/expiry/limit/transport,
backup/delivery dan persistence sebelum owner mengaktifkan sales.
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
publication, rollback setelah kegagalan, crypto backup v4, dan admin-key retention.
Fixture sintetis bukan bukti live acceptance pada vendor fresh.
