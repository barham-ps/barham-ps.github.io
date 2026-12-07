#!/usr/bin/env bash
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
report() { printf '%s\n' "$1" | tee -a "$GITHUB_STEP_SUMMARY"; }
case "$1" in
waf)
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends apache2 libapache2-mod-security2 modsecurity-crs
  sudo systemctl stop apache2
  trap 'sudo systemctl stop apache2 || true; rm -rf -- "$work"' EXIT
  sudo a2enmod security2 >/dev/null
  sudo cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
  sudo sed -i 's/^SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf
  sudo grep -q '^SecRuleEngine On' /etc/modsecurity/modsecurity.conf
  printf 'Listen 127.0.0.1:18766\n' | sudo tee /etc/apache2/ports.conf >/dev/null
  printf 'WAF synthetic fixture\n' | sudo tee /var/www/html/index.html >/dev/null
  sudo apache2ctl configtest
  sudo systemctl start apache2
  test "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18766/)" = 200
  status=$(curl -sS -o /dev/null -w '%{http_code}' --get --data-urlencode 'q=<script>alert(1)</script>' http://127.0.0.1:18766/)
  test "$status" = 403
  sudo grep -q 'id "941' /var/log/apache2/error.log
  report "ModSecurity + OWASP CRS: benign loopback request allowed and synthetic XSS request blocked by the real CRS. Lab only; not the Pages production WAF."
  ;;
ids)
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends suricata
  suricata -V
  mkdir "$work/logs"
  cat > "$work/test.rules" <<'RULES'
alert udp any any -> any 55555 (msg:"Portal synthetic IDS control"; content:"PORTAL_IDS_MARKER"; sid:1000001; rev:1;)
RULES
  python3 - "$work/test.pcap" <<'PY'
import struct, socket, sys
marker=b"PORTAL_IDS_MARKER"
udp=struct.pack("!HHHH", 44444, 55555, 8+len(marker), 0)+marker
ip=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(udp),1,0,64,17,0,socket.inet_aton("192.0.2.1"),socket.inet_aton("192.0.2.2"))
eth=b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
frame=eth+ip+udp
with open(sys.argv[1],"wb") as f:
    f.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
    f.write(struct.pack("<IIII",1,0,len(frame),len(frame))+frame)
PY
  suricata -r "$work/test.pcap" -S "$work/test.rules" -l "$work/logs" -k none --runmode single > "$work/suricata.log" 2>&1
  grep -q '1:1000001:1' "$work/logs/fast.log"
  report "Suricata: offline packet replay triggered the actual synthetic IDS rule. No live network monitoring or production IDS."
  ;;
vault)
  curl --fail --silent --show-error --location --max-time 180 'https://github.com/openbao/openbao/releases/download/v2.7.3/openbao_2.7.3_linux_amd64.deb' -o "$work/bao.deb"
  printf '%s  %s\n' 0800c71469c1d7a5d5c9fb37ce0e441cad97d9fe122dab70391c8371e290b935 "$work/bao.deb" | sha256sum --check --status
  dpkg-deb -x "$work/bao.deb" "$work/package"
  bao=$(find "$work/package" -type f -name bao -print -quit)
  test -n "$bao"
  "$bao" version
  export BAO_ADDR=http://127.0.0.1:18767
  root_token=$(openssl rand -hex 32)
  "$bao" server -dev -dev-listen-address=127.0.0.1:18767 -dev-root-token-id="$root_token" > "$work/bao.log" 2>&1 &
  server=$!
  trap 'kill "$server" 2>/dev/null || true; rm -rf -- "$work"' EXIT
  for i in $(seq 1 30); do
    if curl -fsS "$BAO_ADDR/v1/sys/health" -o /dev/null; then break; fi
    sleep 1
  done
  curl -fsS "$BAO_ADDR/v1/sys/health" -o /dev/null
  export BAO_TOKEN="$root_token"
  "$bao" kv put secret/portal-fixture value=synthetic-only >/dev/null
  cat > "$work/reader.hcl" <<'HCL'
path "secret/data/portal-fixture" {
  capabilities = ["read"]
}
HCL
  "$bao" policy write portal-fixture-reader "$work/reader.hcl" >/dev/null
  reader=$("$bao" token create -policy=portal-fixture-reader -no-default-policy -ttl=2m -field=token)
  test "$(BAO_TOKEN="$reader" "$bao" kv get -field=value secret/portal-fixture)" = synthetic-only
  if BAO_TOKEN="$reader" "$bao" kv put secret/portal-fixture value=forbidden > "$work/denied.log" 2>&1; then
    echo "Read-only policy failed" >&2
    exit 1
  fi
  grep -qi 'permission denied' "$work/denied.log"
  report "OpenBao: loopback-only synthetic vault, limited read token allowed read and denied write. No real secrets or production vault."
  ;;
*) exit 2;;
esac
