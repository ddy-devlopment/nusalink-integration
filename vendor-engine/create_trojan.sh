#!/bin/bash

CHATID=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 3)
KEY=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 2)
TIME="10"
URL="https://api.telegram.org/bot$KEY/sendMessage"

Login=$1
masaaktif=$2
iplimit=$3
Quota=$4
user="${Login}TR$(tr -dc 0-9 </dev/urandom | head -c3)"
IP=$(curl -sS ipv4.icanhazip.com)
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

ISP=$(cat /etc/xray/isp)
CITY=$(cat /etc/xray/city)
domain=$(cat /etc/xray/domain)
domainfront=$([ -s /etc/xray/domainfront ] && cat /etc/xray/domainfront || echo "null")
nsdomain=ns-$domain
pubkey=$(cat /etc/slowdns/server.pub)
nama=$(cat /etc/xray/username)
uuid=$(cat /proc/sys/kernel/random/uuid)
clear
tgl=$(date -d "$masaaktif days" +"%d")
bln=$(date -d "$masaaktif days" +"%b")
thn=$(date -d "$masaaktif days" +"%Y")
expe="$tgl $bln, $thn"
tgl2=$(date +"%d")
bln2=$(date +"%b")
thn2=$(date +"%Y")
tnggl="$tgl2 $bln2, $thn2"
exp=`date -d "$masaaktif days" +"%Y-%m-%d"`

sed -i '/#trojanws$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
sed -i '/#trojangrpc$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
sed -i '/#trojanhttpupgrade$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
sed -i '/#trojanxhttp$/a\#! '"$user $exp"'\
},{"password": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json

systemctl restart xray
trojanlink1="trojan://${uuid}@${domain}:443?mode=gun&security=tls&type=grpc&serviceName=trojan-grpc&sni=${domain}#${user}"
trojanlink="trojan://${uuid}@${domain}:443?path=%2Ftrojan-ws&security=tls&host=${domain}&type=ws&sni=${domain}#${user}"
trojanlink2="trojan://${uuid}@${domain}:80?path=%2Ftrojan-ws&security=none&host=${domain}&type=ws#${user}"
trojanlinkfront="trojan://${uuid}@${domainfront}:443?path=%2Ftrojan-ws&security=tls&host=${domainfront}&type=ws&sni=${domainfront}#${user}"
trojanlinkfront2="trojan://${uuid}@${domainfront}:80?path=%2Ftrojan-ws&security=none&host=${domainfront}&type=ws#${user}"
trojanlink3="trojan://${uuid}@${domain}:443?path=%2Ftrojan-hu&security=tls&host=${domain}&type=httpupgrade&sni=${domain}#${user}"
trojanlink4="trojan://${uuid}@${domain}:443?path=%2Ftrojan-xhttp&security=tls&host=${domain}&type=xhttp&sni=${domain}#${user}"

if [ ! -e /etc/trojan ]; then
  mkdir -p /etc/trojan
fi

if [[ $iplimit -gt 0 ]]; then
  mkdir -p /etc/kyt/limit/trojan/ip
  echo -e "$iplimit" > /etc/kyt/limit/trojan/ip/$user
else
  echo > /dev/null
fi

if [ -z ${Quota} ]; then
  Quota="0"
fi

c=$(echo "${Quota}" | sed 's/[^0-9]*//g')
d=$((${c} * 1024 * 1024 * 1024))

if [[ ${c} != "0" ]]; then
  echo "${d}" >/etc/trojan/${user}
fi

if [ -s /etc/xray/domainfront ] && [ "$(cat /etc/xray/domainfront)" != "$(cat /etc/xray/domain)" ]; then
  cf_status=true
  domainfront=$(cat /etc/xray/domainfront)
  INFO_DOMAIN_CDN="Domain    : ${domainfront}
"
  TEXT_LINK_CDN="◇━━━━━━━━━━━━━━━━━◇
TROJAN CDN TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlinkfront}</code>
◇━━━━━━━━━━━━━━━━━◇
TROJAN CDN NO TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlinkfront2}</code>
"
else
  cf_status=false
  domainfront=$(cat /etc/xray/domain)
  INFO_DOMAIN_CDN=""
  TEXT_LINK_CDN=""
fi

curl -s -o /dev/null -X POST "https://api.telegram.org/bot$KEY/sendMessage" \
-F chat_id="$CHATID" \
-F parse_mode="HTML" \
-F text="◇━━━━━━━━━━━━━━━━━◇
      XRAY/TROJAN
◇━━━━━━━━━━━━━━━━━◇
Remarks   : ${user}
Domain    : ${domain}
${INFO_DOMAIN_CDN}Limit Quota : ${Quota} GB
NSHost    : <code>${nsdomain}</code>
Pubkey    : <code>${pubkey}</code>
Port TLS  : 400-900
Port NTLS : 80, 8080, 8081-9999
Password  : <code>${uuid}</code>
Security  : auto
network   : ws / grpc / httpupgrade / xhttp
Path      : /trojan-ws | /trojan-hu | /trojan-xhttp
ServiceName : trojan-grpc
◇━━━━━━━━━━━━━━━━━◇
TROJAN TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlink}</code>
◇━━━━━━━━━━━━━━━━━◇
TROJAN NTLS
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlink2}</code>
${TEXT_LINK_CDN}◇━━━━━━━━━━━━━━━━━◇
TROJAN GRPC
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlink1}</code>
◇━━━━━━━━━━━━━━━━━◇
TROJAN HTTPUPGRADE
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlink3}</code>
◇━━━━━━━━━━━━━━━━━◇
TROJAN XHTTP
◇━━━━━━━━━━━━━━━━━◇
<code>${trojanlink4}</code>
◇━━━━━━━━━━━━━━━━━◇
Info Script    : https://${domain}:81/
◇━━━━━━━━━━━━━━━━━◇
Aktif Selama   : $masaaktif Hari
Dibuat Pada    : $tnggl
Berakhir Pada  : $expe
◇━━━━━━━━━━━━━━━━━◇
"

TEXT1="<code>◇━━━━━━━━━━━━━━━━━◇
*_PEMBELIAN BERHASIL_*
◇━━━━━━━━━━━━━━━━━◇
-» PRODUK : TROJAN
-» REGION : $CITY
-» REQ CONFIG : 
-» REQ NAMA : $user
-» DEVICE : $iplimit IP
-» HARGA : 
-» AKTIF : $masaaktif HARI
-» TGL EXP : $expe
◇━━━━━━━━━━━━━━━━━◇
$nama </code>"
curl -s --max-time $TIME -d "chat_id=$CHATID&disable_web_page_preview=1&text=$TEXT1&parse_mode=html" $URL >/dev/null

systemctl restart xray > /dev/null 2>&1
clear
echo -e " TROJAN XRAY "
echo -e " Remark        : ${user}"
echo -e " Domain        : ${domain}"
if $cf_status; then
echo -e " Domain CDN    : ${domainfront}"
fi
echo -e " NS            : ${nsdomain}"
echo -e " Pubkey        : ${pubkey}"
echo -e " Limit Quota   : ${Quota} GB"
echo -e " Limit Ip      : ${iplimit} IP"
echo -e " Port TLS      : 400,8443"
echo -e " Port WS       : 80,8880,8080,2082"
echo -e " Key           : ${uuid}"
echo -e " Locations     : $CITY"
echo -e " ISP           : $ISP"
echo -e " AlterId       : 0"
echo -e " Security      : auto"
echo -e " Network       : ws / grpc / httpupgrade / xhttp"
echo -e " Path WS       : /trojan-ws"
echo -e " Path HU       : /trojan-hu"
echo -e " Path XHTTP    : /trojan-xhttp"
echo -e " ServiceName   : trojan-grpc"

echo -e " Link TLS      : ${trojanlink}"
echo -e " Link WS       : ${trojanlink2}"
if $cf_status; then
echo -e " Link TLS CDN  : ${trojanlinkfront}"
echo -e " Link WS CDN   : ${trojanlinkfront2}"
fi
echo -e " Link GRPC     : ${trojanlink1}"
echo -e " Link HU       : ${trojanlink3}"
echo -e " Link XHTTP    : ${trojanlink4}"
echo -e " OpenClash     : https://${domain}:81/trojan-$user.txt"

echo -e " Days in       : $masaaktif Day "
echo -e " Expiry in     : $expe "