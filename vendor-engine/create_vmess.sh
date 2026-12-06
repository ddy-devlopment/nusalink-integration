#!/bin/bash

CHATID=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 3)
KEY=$(grep -E "^#bot# " "/etc/bot/.bot.db" | cut -d ' ' -f 2)
TIME="10"
URL="https://api.telegram.org/bot$KEY/sendMessage"

Login=$1
masaaktif=$2
iplimit=$3
Quota=$4
user="${Login}VM$(tr -dc 0-9 </dev/urandom | head -c3)"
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

sed -i '/#vmess$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
sed -i '/#vmessgrpc$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
sed -i '/#vmesshttpupgrade$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json
sed -i '/#vmesxhttp$/a\### '"$user $exp"'\
},{"id": "'""$uuid""'","alterId": '"0"',"email": "'""$user""'"' /etc/xray/config.json

asu=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domain}",
      "port": "443",
      "id": "${uuid}",
      "aid": "0",
      "net": "ws",
      "path": "/vmess",
      "type": "none",
      "host": "${domain}",
      "tls": "tls",
      "sni": "${domain}"
}
EOF`
ask=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domain}",
      "port": "80",
      "id": "${uuid}",
      "aid": "0",
      "net": "ws",
      "path": "/vmess",
      "type": "none",
      "host": "${domain}",
      "tls": "none"
}
EOF`
asufront=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domainfront}",
      "port": "443",
      "id": "${uuid}",
      "aid": "0",
      "net": "ws",
      "path": "/vmess",
      "type": "none",
      "host": "${domainfront}",
      "tls": "tls",
      "sni": "${domainfront}"
}
EOF`
askfront=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domainfront}",
      "port": "80",
      "id": "${uuid}",
      "aid": "0",
      "net": "ws",
      "path": "/vmess",
      "type": "none",
      "host": "${domainfront}",
      "tls": "none"
}
EOF`
grpc=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domain}",
      "port": "443",
      "id": "${uuid}",
      "aid": "0",
      "net": "grpc",
      "path": "vmess-grpc",
      "type": "none",
      "host": "${domain}",
      "tls": "tls",
      "sni": "${domain}"
}
EOF`
hu=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domain}",
      "port": "443",
      "id": "${uuid}",
      "aid": "0",
      "net": "httpupgrade",
      "path": "/vmess-hu",
      "type": "none",
      "host": "${domain}",
      "tls": "tls",
      "sni": "${domain}"
}
EOF`
xhttp=`cat<<EOF
      {
      "v": "2",
      "ps": "${user}",
      "add": "${domain}",
      "port": "443",
      "id": "${uuid}",
      "aid": "0",
      "net": "xhttp",
      "path": "/vmess-xhttp",
      "type": "none",
      "host": "${domain}",
      "tls": "tls",
      "sni": "${domain}"
}
EOF`

vmesslink1="vmess://$(echo $asu | base64 -w 0)"
vmesslink2="vmess://$(echo $ask | base64 -w 0)"
vmesslinkfront1="vmess://$(echo $asufront | base64 -w 0)"
vmesslinkfront2="vmess://$(echo $askfront | base64 -w 0)"
vmesslink3="vmess://$(echo $grpc | base64 -w 0)"
vmesslink4="vmess://$(echo $hu | base64 -w 0)"
vmesslink5="vmess://$(echo $xhttp | base64 -w 0)"

if [ ! -e /etc/vmess ]; then
  mkdir -p /etc/vmess
fi

if [[ $iplimit -gt 0 ]]; then
  mkdir -p /etc/kyt/limit/vmess/ip
  echo -e "$iplimit" > /etc/kyt/limit/vmess/ip/$user
else
  echo > /dev/null
fi

if [ -z ${Quota} ]; then
  Quota="0"
fi

c=$(echo "${Quota}" | sed 's/[^0-9]*//g')
d=$((${c} * 1024 * 1024 * 1024))

if [[ ${c} != "0" ]]; then
  echo "${d}" >/etc/vmess/${user}
fi

if [ -s /etc/xray/domainfront ] && [ "$(cat /etc/xray/domainfront)" != "$(cat /etc/xray/domain)" ]; then
  cf_status=true
  domainfront=$(cat /etc/xray/domainfront)
  INFO_DOMAIN_CDN="Domain    : ${domainfront}
"
  TEXT_LINK_CDN="◇━━━━━━━━━━━━━━━━━◇
VMESS CDN TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslinkfront1}</code>
◇━━━━━━━━━━━━━━━━━◇
VMESS CDN NO TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslinkfront2}</code>
"
else
  cf_status=false
  domainfront=$(cat /etc/xray/domain)
  INFO_DOMAIN_CDN=""
  TEXT_LINK_CDN=""
fi

TEXT_DETAIL="◇━━━━━━━━━━━━━━━━━◇
      XRAY/VMESS
◇━━━━━━━━━━━━━━━━━◇
Remarks   :<code> ${user} </code>
Domain    : <code>${domain}</code>
${INFO_DOMAIN_CDN}NSHost    : <code>${nsdomain}</code>
Pubkey    : <code>${pubkey}</code>
Limit Quota : ${Quota} GB
Port TLS  : 400-900
Port NTLS : 80, 8080, 8081-9999
id        :<code>${uuid}</code>
alterId   : 0
Security  : auto
network   : ws / grpc / httpupgrade / xhttp
Path      : /vmess | /vmess-hu | /vmess-xhttp
ServiceName : vmess-grpc
◇━━━━━━━━━━━━━━━━━◇
VMESS WS TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslink1}</code>
◇━━━━━━━━━━━━━━━━━◇
VMESS WS NO TLS
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslink2}</code>
${TEXT_LINK_CDN}◇━━━━━━━━━━━━━━━━━◇
VMESS gRPC
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslink3}</code>
◇━━━━━━━━━━━━━━━━━◇
VMESS HTTPUPGRADE
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslink4}</code>
◇━━━━━━━━━━━━━━━━━◇
VMESS XHTTP
◇━━━━━━━━━━━━━━━━━◇
<code>${vmesslink5}</code>
◇━━━━━━━━━━━━━━━━━◇
Info Script    : https://${domain}:81/
◇━━━━━━━━━━━━━━━━━◇
Aktif Selama   : $masaaktif Hari
Dibuat Pada    : $tnggl
Berakhir Pada  : $expe
◇━━━━━━━━━━━━━━━━━◇
"

curl -s --max-time $TIME \
  -d "chat_id=$CHATID" \
  -d "parse_mode=html" \
  -d "disable_web_page_preview=true" \
  --data-urlencode "text=$TEXT_DETAIL" \
  "$URL" >/dev/null

TEXT="<code>◇━━━━━━━━━━━━━━━━━◇
*_PEMBELIAN BERHASIL_*
◇━━━━━━━━━━━━━━━━━◇
-» PRODUK : VMESS
-» REGION : $CITY
-» REQ CONFIG : 
-» REQ NAMA : $user
-» DEVICE : $iplimit IP
-» HARGA : 
-» AKTIF : $masaaktif HARI
-» TGL EXP : $expe
◇━━━━━━━━━━━━━━━━━◇
$nama </code>"
curl -s --max-time $TIME -d "chat_id=$CHATID&disable_web_page_preview=1&text=$TEXT&parse_mode=html" $URL >/dev/null

systemctl restart xray > /dev/null 2>&1
clear
echo -e " VMESS XRAY "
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
echo -e " Path WS       : /vmess"
echo -e " Path HU       : /vmess-hu"
echo -e " Path XHTTP    : /vmess-xhttp"
echo -e " ServiceName   : vmess-grpc"

echo -e " Link TLS      : ${vmesslink1}"
echo -e " Link WS       : ${vmesslink2}"
if $cf_status; then
echo -e " Link TLS CDN  : ${vmesslinkfront1}"
echo -e " Link WS CDN   : ${vmesslinkfront2}"
fi
echo -e " Link GRPC     : ${vmesslink3}"
echo -e " Link HU       : ${vmesslink4}"
echo -e " Link XHTTP    : ${vmesslink5}"
echo -e " OpenClash     : https://${domain}:81/vmess-$user.txt"

echo -e " Days in       : $masaaktif Day "
echo -e " Expiry in     : $expe "