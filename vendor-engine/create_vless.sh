#!/bin/bash

CHATID=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 3)
KEY=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 2)
TIME="10"
URL="https://api.telegram.org/bot$KEY/sendMessage"

Login=$1
masaaktif=$2
iplimit=$3
Quota=$4
user="${Login}VL$(tr -dc 0-9 </dev/urandom | head -c3)"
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
exp=$(date -d "$masaaktif days" +"%Y-%m-%d")

sed -i '/#vless$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
sed -i '/#vlessgrpc$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
sed -i '/#vlesshttpupgrade$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json
sed -i '/#vlessxhttp$/a\#& '"$user $exp"'\
},{"id": "'""$uuid""'","email": "'""$user""'"' /etc/xray/config.json

vlesslink1="vless://${uuid}@${domain}:443?path=/vless&security=tls&host=${domain}&encryption=none&type=ws&sni=${domain}#${user}"
vlesslink2="vless://${uuid}@${domain}:80?path=/vless&security=none&host=${domain}&encryption=none&type=ws#${user}"
vlesslinkfront1="vless://${uuid}@${domainfront}:443?path=/vless&security=tls&host=${domainfront}&encryption=none&type=ws&sni=${domainfront}#${user}"
vlesslinkfront2="vless://${uuid}@${domainfront}:80?path=/vless&security=none&host=${domainfront}&encryption=none&type=ws#${user}"
vlesslink3="vless://${uuid}@${domain}:443?mode=gun&security=tls&host=${domain}&encryption=none&type=grpc&serviceName=vless-grpc&sni=${domain}#${user}"
vlesslink4="vless://${uuid}@${domain}:443?path=/vless-hu&security=tls&host=${domain}&encryption=none&type=httpupgrade&sni=${domain}#${user}"
vlesslink5="vless://${uuid}@${domain}:443?path=/vless-xhttp&security=tls&host=${domain}&encryption=none&type=xhttp&sni=${domain}#${user}"

if [ ! -e /etc/vless ]; then
  mkdir -p /etc/vless
fi

if [[ $iplimit -gt 0 ]]; then
  mkdir -p /etc/kyt/limit/vless/ip
  echo -e "$iplimit" > /etc/kyt/limit/vless/ip/$user
else
  echo > /dev/null
fi

if [ -z ${Quota} ]; then
  Quota="0"
fi

c=$(echo "${Quota}" | sed 's/[^0-9]*//g')
d=$((${c} * 1024 * 1024 * 1024))

if [[ ${c} != "0" ]]; then
  echo "${d}" >/etc/vless/${user}
fi

clear
if [ -s /etc/xray/domainfront ] && [ "$(cat /etc/xray/domainfront)" != "$(cat /etc/xray/domain)" ]; then
  cf_status=true
  domainfront=$(cat /etc/xray/domainfront)
  INFO_DOMAIN_CDN="Domain    : ${domainfront}
"
  TEXT_LINK_CDN="◇━━━━━━━━━━━━━━━━━◇
VLESS CDN TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslinkfront1}</code>
◇━━━━━━━━━━━━━━━━━◇
VLESS CDN NO TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslinkfront2}</code>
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
      XRAY/VLESS
◇━━━━━━━━━━━━━━━━━◇
Remarks   : ${user}
Domain    : ${domain}
${INFO_DOMAIN_CDN}Limit Quota : ${Quota} GB
NSHost    : <code>${nsdomain}</code>
Pubkey    : <code>${pubkey}</code>
Port TLS  : 400-900
Port NTLS : 80, 8080, 8081-9999
id        : <code>${uuid}</code>
alterId   : 0
Security  : auto
network   : ws / grpc / httpupgrade / xhttp
Path      : /vless | /vless-hu | /vless-xhttp
ServiceName : vless-grpc
◇━━━━━━━━━━━━━━━━━◇
LINK TLS  
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslink1}</code>
◇━━━━━━━━━━━━━━━━━◇
LINK NTLS 
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslink2}</code>
${TEXT_LINK_CDN}◇━━━━━━━━━━━━━━━━━◇
LINK GRPC 
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslink3}</code>
◇━━━━━━━━━━━━━━━━━◇
LINK HTTPUPGRADE
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslink4}</code>
◇━━━━━━━━━━━━━━━━━◇
LINK XHTTP
◇━━━━━━━━━━━━━━━━━◇
<code>${vlesslink5}</code>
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
-» PRODUK : VLESS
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
echo -e " VLESS XRAY "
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
echo -e " Path WS       : /vless"
echo -e " Path HU       : /vless-hu"
echo -e " Path XHTTP    : /vless-xhttp"
echo -e " ServiceName   : vless-grpc"

echo -e " Link TLS      : ${vlesslink1}"
echo -e " Link WS       : ${vlesslink2}"
if $cf_status; then
echo -e " Link TLS CDN  : ${vlesslinkfront1}"
echo -e " Link WS CDN   : ${vlesslinkfront2}"
fi
echo -e " Link GRPC     : ${vlesslink3}"
echo -e " Link HU       : ${vlesslink4}"
echo -e " Link XHTTP    : ${vlesslink5}"
echo -e " OpenClash     : https://${domain}:81/vless-$user.txt"

echo -e " Days in       : $masaaktif Day "
echo -e " Expiry in     : $expe "