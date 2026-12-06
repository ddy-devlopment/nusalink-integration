#!/bin/bash
# Script Unlock All Protocol Account for API (Telegram + Webhook Laravel)

user="$1"
proto="$(echo "$2" | tr '[:upper:]' '[:lower:]')"
reason="${3:-Locked from website}" # Default reason jika kosong

if [[ -z "$user" || -z "$proto" ]]; then
    echo "Error: Missing parameters. Usage: bash unlock_user.sh <username> <protocol> [Reason]"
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
<b>⚠️ NOTIF UNLOCK ACCOUNT ⚠️</b>
────────────────────
Username  : $user
Protocol  : ${proto^^}
Expired   : ${exp:-N/A}
Status    : UNLOCKED
Reason    : $reason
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
            "status": "active",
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
        passwd -u "$user" > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Kuncian akun SSH $user berhasil dibuka."
        ;;

    vmess)
        if grep -i -w -q "$user" /etc/xray/config.json; then
            echo "Error: Akun VMess $user sudah aktif di config.json!"
            exit 1
        fi

        uuid=$(grep -E "^###" "/etc/xray/.lock.db" | grep -wE "${user}" | cut -d " " -f 4 | sort | uniq | tail -n1)
        exp=$(grep -E "^###" "/etc/xray/.lock.db" | grep -wE "${user}" | cut -d " " -f 3 | sort | uniq | tail -n1)

        if [[ -z "$uuid" ]]; then
            echo "Error: Data lock VMess untuk $user tidak ditemukan!"
            exit 1
        fi

        sed -i '/#vmess$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#vmessgrpc$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#vmesshttpupgrade$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#vmesxhttp$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
        sed -i "/^### $user/d" /etc/xray/.lock.db
        systemctl restart xray > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Kuncian akun VMess $user berhasil dibuka."
        ;;

    vless)
        if grep -i -w -q "$user" /etc/xray/config.json; then
            echo "Error: Akun VLess $user sudah aktif di config.json!"
            exit 1
        fi

        uuid=$(grep -E "^#&" "/etc/xray/.lock.db" | grep -wE "${user}" | cut -d " " -f 4 | sort | uniq | tail -n1)
        exp=$(grep -E "^#&" "/etc/xray/.lock.db" | grep -wE "${user}" | cut -d " " -f 3 | sort | uniq | tail -n1)

        if [[ -z "$uuid" ]]; then
            echo "Error: Data lock VLess untuk $user tidak ditemukan!"
            exit 1
        fi

        sed -i '/#vless$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#vlessgrpc$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#vlesshttpupgrade$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#vlessxhttp$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i "/^#& $user/d" /etc/xray/.lock.db
        systemctl restart xray > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Kuncian akun VLess $user berhasil dibuka."
        ;;

    trojan)
        if grep -i -w -q "$user" /etc/xray/config.json; then
            echo "Error: Akun Trojan $user sudah aktif di config.json!"
            exit 1
        fi

        uuid=$(grep -E "^#!" "/etc/xray/.lock.db" | grep -wE "${user}" | cut -d " " -f 4 | sort | uniq | tail -n1)
        exp=$(grep -E "^#!" "/etc/xray/.lock.db" | grep -wE "${user}" | cut -d " " -f 3 | sort | uniq | tail -n1)

        if [[ -z "$uuid" ]]; then
            echo "Error: Data lock Trojan untuk $user tidak ditemukan!"
            exit 1
        fi

        sed -i '/#trojanws$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#trojangrpc$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#trojanhttpupgrade$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i '/#trojanxhttp$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
        sed -i "/^#! $user/d" /etc/xray/.lock.db
        systemctl restart xray > /dev/null 2>&1
        send_telegram &
        send_webhook &
        echo "Success: Kuncian akun Trojan $user berhasil dibuka."
        ;;

    *)
        echo "Error: Protokol tidak dikenali! Pilih: ssh, vmess, vless, atau trojan"
        exit 1
        ;;
esac