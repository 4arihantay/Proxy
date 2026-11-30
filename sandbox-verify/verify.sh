#!/bin/bash
# Standalone verification of the new engine policy against the sandbox config.
PROXY=http://127.0.0.1:18081
ADMIN=http://127.0.0.1:18099
TOKEN=sandbox-verify-token-1234567890

probe() {
  local label="$1" url="$2" expect="$3"
  local out code
  out=$(curl -s -o /dev/null -w "%{http_code}|%{errormsg}" --max-time 25 -x "$PROXY" "$url" 2>/dev/null)
  code="${out%%|*}"
  local msg="${out#*|}"
  # A CONNECT denial never reaches curl as an HTTP status: the engine answers the
  # tunnel request with 403/502 and curl reports the failure text.
  if [ "$code" = "000" ] && echo "$msg" | grep -q "response $expect"; then code="$expect"; fi
  if [ "$code" = "$expect" ]; then
    echo "PASS  $label  $url -> $code  [$msg]"
  else
    echo "FAIL  $label  $url -> $code  [$msg] (expected $expect)"
  fi
}

for i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -s -o /dev/null --max-time 3 -H "Authorization: Bearer $TOKEN" "$ADMIN/admin/health"; then break; fi
  sleep 1
done
echo "=== engine health ==="
curl -s -H "Authorization: Bearer $TOKEN" "$ADMIN/admin/health"; echo

echo
echo "=== policy probes (HTTP/CONNECT via $PROXY) ==="
probe "whitelist-allowed"      "https://www.google.com/generate_204" "204"
probe "block-exception"        "https://mail.google.com/"            "403"
probe "unlisted-must-drop"     "https://www.example.com/"            "403"
probe "unlisted-must-drop-2"   "https://www.speedtest.net.cdn.cloudflare.net/" "403"
probe "exact-domain-allowed"   "https://www.cloudflare.com/"         "200"
probe "pinned-vpn-failclosed"  "https://en.wikipedia.org/"           "502"
probe "pool-member-egress"     "https://www.nist.gov/"               "200"

echo
echo "=== SOCKS5 (1080-style listener on 18082) ==="
curl -s -o /dev/null -w "socks5 unlisted https://www.example.com/ -> %{http_code} (expect 000 = refused)\n" --max-time 20 --proxy socks5h://127.0.0.1:18082 https://www.example.com/
curl -s -o /dev/null -w "socks5 allowed  https://www.google.com/generate_204 -> %{http_code} (expect 204)\n" --max-time 25 --proxy socks5h://127.0.0.1:18082 https://www.google.com/generate_204

echo
echo "=== system route table: engine-added entries (metric 9000) ==="
route print 2>/dev/null | grep -c "9000" | sed 's/^/metric-9000 route lines: /'

echo
echo "=== engine status (counters / recent decisions) ==="
curl -s -H "Authorization: Bearer $TOKEN" "$ADMIN/admin/status" | tail -c 4000
echo
echo "=== engine log tail ==="
tail -n 25 engine.log
