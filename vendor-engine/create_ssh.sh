#!/bin/bash
export TERM=xterm
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

CHATID=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 3)
KEY=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 2)
TIME="10"
URL="https://api.telegram.org/bot$KEY/sendMessage"

user=$1
Pass=$2
iplimit=$3
masaaktif=$4
Login="${user}SSH$(tr -dc 0-9 </dev/urandom | head -c3)"

IP=$(curl -s -f --connect-timeout 5 ipv4.icanhazip.com 2>/dev/null)
if [[ -z "$IP" || ! "$IP" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    IP=$(cat /usr/bin/.ipvps 2>/dev/null)
fi
data_server=$(curl -v --insecure --silent https://google.com/ 2>&1 | grep Date | sed -e 's/< Date: //')
date_list=$(date +"%Y-%m-%d" -d "$data_server")
data_ip="https://raw.githubusercontent.com/Diah082/izin/main/ip"

checking_sc() {
  useexp=$(wget -qO- $data_ip | grep $IP | awk '{print $3}')

  if [[ "$useexp" == "Lifetime" ]]; then
    return
  fi
  date_list_epoch=$(date -d "$date_list" +%s)
  useexp_epoch=$(date -d "$useexp" +%s 2>/dev/null)

  if [[ $? -ne 0 || $date_list_epoch -gt $useexp_epoch ]]; then
    echo -e "────────────────────────────────────────────"
    echo -e "          404 NOT FOUND AUTOSCRIPT          "
    echo -e "────────────────────────────────────────────"
    echo -e ""
    echo -e "            PERMISSION DENIED !"
    echo -e "   Your VPS $IP Has been Banned"
    echo -e "     Buy access permissions for scripts"
    echo -e "             Contact Admin :"
    echo -e "      WhatsApp wa.me/6282326322300"
    echo -e "────────────────────────────────────────────"
    exit 1
  fi
}

if getent group "$Login" > /dev/null; then
    GROUP_OPTION="-g $Login"
else
    /usr/sbin/groupadd "$Login"
    GROUP_OPTION="-g $Login"
fi

egrep "^$Login" /etc/passwd >/dev/null
if [ $? -eq 0 ]; then
    echo "User $Login sudah ada."
    exit 1
fi

ISP=$(cat /etc/xray/isp 2>/dev/null)
CITY=$(cat /etc/xray/city 2>/dev/null)
domain=$(cat /etc/xray/domain 2>/dev/null)
domainfront=$([ -s /etc/xray/domainfront ] && cat /etc/xray/domainfront || echo "null")
nama=$(cat /etc/xray/username 2>/dev/null)
nsdomain=ns-$domain
pubkey=$(cat /etc/slowdns/server.pub)

tgl=$(date -d "$masaaktif days" +"%d")
bln=$(date -d "$masaaktif days" +"%b")
thn=$(date -d "$masaaktif days" +"%Y")
expe="$tgl $bln, $thn"
tgl2=$(date +"%d")
bln2=$(date +"%b")
thn2=$(date +"%Y")
tnggl="$tgl2 $bln2, $thn2"

/usr/sbin/useradd -e "$(date -d "$masaaktif days" +"%Y-%m-%d")" -s /bin/false -M $GROUP_OPTION "$Login"
echo -e "$Pass\n$Pass\n" | passwd $Login &> /dev/null

hariini=$(date -d "0 days" +"%Y-%m-%d")
expi=$(date -d "$masaaktif days" +"%Y-%m-%d")

egrep "^$Login" /etc/passwd >/dev/null
if [ $? -ne 0 ]; then
    echo "Gagal membuat user $Login. Periksa log untuk detail."
    exit 1
fi

# --- CATAT KE DATABASE /etc/ssh/.ssh.db UNTUK BACKUP RECOVERY ---
if [ ! -e /etc/ssh ]; then
  mkdir -p /etc/ssh
fi
sed -i "/^#ssh# $Login/d" /etc/ssh/.ssh.db 2>/dev/null
echo "#ssh# $Login $Pass $expi $iplimit" >> /etc/ssh/.ssh.db
# ----------------------------------------------------------------

if [[ $iplimit -gt 0 ]]; then
  mkdir -p /etc/kyt/limit/ssh/ip/
  echo -e "$iplimit" > /etc/kyt/limit/ssh/ip/$Login
fi

TEXT0="
<code>◇━━━━━━━━━━━━━━━━━◇</code>
<code>SSH OVPN Account     </code>
<code>◇━━━━━━━━━━━━━━━━━◇</code>
<code>Username         : </code> <code>$Login</code>
<code>Password         : </code> <code>$Pass</code>
<code>Limit Quota      : </code> <code>$Quota</code>
<code>◇━━━━━━━━━━━━━━━━━◇</code>
<code>IP               : $IP</code>
<code>Host             : </code> <code>$domain</code>
<code>Host CDN         : </code> <code>$domainfront</code>
<code>Host NS          : </code> <code>$nsdomain</code>
<code>Public Key       : </code> <code>$pubkey</code>
<code>DNS Server       : </code> <code>$IP:53</code>
<code>Port OpenSSH     : 443, 80, 22</code>
<code>Port Dropbear    : 443, 109</code>
<code>Port SSH WS      : 80, 8080, 8081-9999 </code>
<code>Port SSH UDP     : 1-65535 </code>
<code>Port SSH SSL WS  : 443</code>
<code>Port SSL/TLS     : 400-900</code>
<code>Port OVPN WS SSL : 443</code>
<code>Port OVPN SSL    : 443</code>
<code>Port OVPN TCP    : 443, 1194</code>
<code>Port OVPN UDP    : 2200</code>
<code>BadVPN UDP       : 7100, 7300, 7300</code>
<code>◇━━━━━━━━━━━━━━━━━◇</code>
<code>SSH WEBSOCKET    : </code><code>$domain:80@$Login:$Pass</code>
<code>SSH SSL          : </code><code>$domain:443@$Login:$Pass</code>
<code>SSH UDP          : </code><code>$domain:1-65535@$Login:$Pass</code>
<code>◇━━━━━━━━━━━━━━━━━◇</code>
<code>Payload WSS      : </code><code>GET wss://BUG.COM/ HTTP/1.1[crlf]Host: $domain[crlf]Upgrade: websocket[crlf][crlf]</code>
<code>◇━━━━━━━━━━━━━━━━━◇</code>
OVPN Download : https://$domain:81/
<code>◇━━━━━━━━━━━━━━━━━◇</code>
<code>Save Link Account: </code>https://$domain:81/ssh-$Login.txt
<code>◇━━━━━━━━━━━━━━━━━◇</code>
Aktif Selama         : $masaaktif Hari
Dibuat Pada          : $tnggl
Berakhir Pada        : $expe
<code>◇━━━━━━━━━━━━━━━━━◇</code>
"

curl -s --max-time $TIME -d "chat_id=$CHATID&disable_web_page_preview=1&text=$TEXT0&parse_mode=html" $URL >/dev/null

TEXT="<code>◇━━━━━━━━━━━━━━━━━◇
*_PEMBELIAN BERHASIL_*
◇━━━━━━━━━━━━━━━━━◇
-» PRODUK : SSH
-» REGION : $CITY
-» REQ CONFIG : 
-» REQ NAMA : $Login
-» DEVICE : $iplimit IP
-» HARGA : 
-» AKTIF : $masaaktif HARI
-» TGL EXP : $expe
◇━━━━━━━━━━━━━━━━━◇
$nama </code>"
curl -s --max-time $TIME -d "chat_id=$CHATID&disable_web_page_preview=1&text=$TEXT&parse_mode=html" $URL >/dev/null

echo -e "  SSH OPENVPN"
echo -e " Remark      : $Login "
echo -e " Password    : $Pass "
echo -e " Limit Ip    : ${iplimit} Devic "
echo -e " Domain      : $domain "
echo -e " Domain CDN  : $domainfront "
echo -e " NS          : $nsdomain "
echo -e " Pubkey      : $pubkey "
echo -e " DNS         : $IP:53 "
echo -e " ISP         : $ISP  "
echo -e " OpenSSH     : 443, 80, 22 "
echo -e " Port UDP    : 1-65535 "
echo -e " SSH WS      : 80,8080,8880,2082 "
echo -e " SSL/TLS     : 443 "
echo -e " OVPN UDP    : 2200 "
echo -e " Port 80     : $domain:80@$Login:$Pass "
echo -e " Port 443    : $domain:443@$Login:$Pass "
echo -e " Port 80 CDN : $domainfront:80@$Login:$Pass "
echo -e " Port 443 CDN: $domainfront:443@$Login:$Pass "
echo -e " Udp Custom  : $domain:1-65535@$Login:$Pass"
echo -e " OpenVpn     : https://$domain:81/ "
echo -e " Account     : https://$domain:81/ssh-$Login.txt "
echo -e " Payload WS  : GET / HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]"
echo -e " Payload TLS : GET wss://$domain/ HTTP/1.1[crlf]Host: [host][crlf]Connection: Upgrade[crlf]User-Agent: [ua][crlf]Upgrade: websocket[crlf][crlf]"
echo -e " Payload ENCD: HEAD / HTTP/1.1[crlf]Host: Masukan_Bug[crlf][crlf]PATCH / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 1[crlf][crlf]"
echo -e " Days in    : $masaaktif Day "
echo -e " Expiry in  : $expe "