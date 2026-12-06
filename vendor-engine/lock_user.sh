#!/bin/bash
# Script Lock All Protocol Account for API (Telegram + Webhook Laravel)

user="$1"
proto="$(echo "$2" | tr '[:upper:]' '[:lower:]')"
reason="${3:-Locked from website}" # Default reason jika kosong
detail="${4:--}"                   # Default detail jika kosong

if [[ -z "$user" || -z "$proto" ]]; then
    echo "Error: Missing parameters. Usage: bash lock_user.sh <username> <protocol>"
    exit 1
fi

# Configuration Webhook Laravel
LARAVEL_URL="https://${BACKEND_URL}/api/vps/account-status"
WEBHOOK_KEY="${AUTH_KEY}"

# Fungsi Kirim Log Telegram
send_telegram() {
    if [[ -f "/etc/bot/.bot.db" ]]; then
        CHATID=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 3)
        KEY=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 2)
        TIME="10"
        URL="https://api.telegram.org/bot$KEY/sendMessage"
        TEXT="<code>────────────────────
<b>⚠️ NOTIF LOCK ACCOUNT ⚠️</b>
────────────────────
Username  : $user
Protocol  : ${proto^^}
Expired   : ${exp:-N/A}
Status    : LOCKED
Reason    : $reason
Detail    : $detail
────────────────────</code>"
        curl -s --max-time $TIME -d "chat_id=$CHATID&disable_web_page_preview=1&text=$TEXT&parse_mode=html" $URL >/dev/null
    fi
}

# Fungsi Kirim Webhook ke Laravel
send_webhook() {
    curl -s -X POST "$LARAVEL_URL" \
         -H "Content-Type: application/json" \
         -d '{
            "username": "'"$user"'",
            "protocol": "'"$proto"'",
            "status": "locked",
            "auth_key": "'"$WEBHOOK_KEY"'"
         }' > /dev/null 2>&1
}

case "$proto" in
    ssh)
        if ! getent passwd "$user" > /dev/null 2>&1; then
            echo "Error: User SSH $user tidak ditemukan!"
            exit 1
        fi
        exp=$(chage -l "$user" | grep "Account expires" | awk -F": " '{print $2}')
        passwd -l "$user" > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Akun SSH $user berhasil dikunci."
        ;;

    vmess)
        if ! grep -qwE "^### $user" /etc/xray/config.json; then
            echo "Error: User VMess $user tidak ditemukan atau sudah dikunci!"
            exit 1
        fi
        uuid=$(grep -E "^},{" "/etc/xray/config.json" | grep -wE '"'"${user}"'"' | cut -d " " -f 2 | cut -d '"' -f 2 | uniq | head -n1)
        exp=$(grep -wE "^### $user" "/etc/xray/config.json" | cut -d ' ' -f 3 | sort | uniq | head -n1)

        if [[ -z "$uuid" ]]; then
            echo "Error: UUID VMess tidak valid!"
            exit 1
        fi

        mkdir -p /etc/xray
        touch /etc/xray/.lock.db
        sed -i "/^### $user /d" /etc/xray/.lock.db
        sed -i '/#vmess$/a\### '"$user $exp $uuid"'' /etc/xray/.lock.db
        sed -i "/^### $user $exp/,/^},{/d" /etc/xray/config.json
        systemctl restart xray > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Akun VMess $user berhasil dikunci."
        ;;

    vless)
        if ! grep -qwE "^#& $user" /etc/xray/config.json; then
            echo "Error: User VLess $user tidak ditemukan atau sudah dikunci!"
            exit 1
        fi
        uuid=$(grep -E "^},{" "/etc/xray/config.json" | grep -wE '"'"${user}"'"' | cut -d " " -f 2 | cut -d '"' -f 2 | uniq | head -n1)
        exp=$(grep -wE "^#& $user" "/etc/xray/config.json" | cut -d ' ' -f 3 | sort | uniq | head -n1)

        if [[ -z "$uuid" ]]; then
            echo "Error: UUID VLess tidak valid!"
            exit 1
        fi

        mkdir -p /etc/xray
        touch /etc/xray/.lock.db
        sed -i "/^#& $user /d" /etc/xray/.lock.db
        sed -i '/#vless$/a\#& '"$user $exp $uuid"'' /etc/xray/.lock.db
        sed -i "/^#& $user $exp/,/^},{/d" /etc/xray/config.json
        systemctl restart xray > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Akun VLess $user berhasil dikunci."
        ;;

    trojan)
        if ! grep -qwE "^#! $user" /etc/xray/config.json; then
            echo "Error: User Trojan $user tidak ditemukan atau sudah dikunci!"
            exit 1
        fi
        uuid=$(grep -E "^},{" "/etc/xray/config.json" | grep -wE '"'"${user}"'"' | cut -d " " -f 2 | cut -d '"' -f 2 | uniq | head -n1)
        exp=$(grep -wE "^#! $user" "/etc/xray/config.json" | cut -d ' ' -f 3 | sort | uniq | head -n1)

        if [[ -z "$uuid" ]]; then
            echo "Error: UUID Trojan tidak valid!"
            exit 1
        fi

        mkdir -p /etc/xray
        touch /etc/xray/.lock.db
        sed -i "/^#! $user /d" /etc/xray/.lock.db
        sed -i '/#trojan$/a\#! '"$user $exp $uuid"'' /etc/xray/.lock.db
        sed -i "/^#! $user $exp/,/^},{/d" /etc/xray/config.json
        systemctl restart xray > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Akun Trojan $user berhasil dikunci."
        ;;

    *)
        echo "Error: Protokol tidak dikenali! Pilih: ssh, vmess, vless, atau trojan"
        exit 1
        ;;
esac