# Engine vendor

`vendor-engine/` berisi enam engine vendor yang dipin oleh
`sources/vendor_local_adapter.py`. Mereka memerlukan layout vendor kompatibel
yang sudah terpasang, bukan installer vendor lengkap.

Source asli mempertahankan atribusi/kontak vendor serta referensi endpoint
upstream. Tidak ada token autentikasi, key bot, atau customer credential tertanam;
source menggunakan variabel dan file konfigurasi pada target. Adapter memeriksa
hash lalu menghapus span notifikasi yang ditinjau sebelum menjalankan operasi
managed. Jangan menjalankan file raw secara langsung.

Tidak ada lisensi open-source baru yang diberikan atas source vendor oleh repo
ini. Hak dan atribusi upstream tetap milik pembuat aslinya.
