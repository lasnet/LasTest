#!/usr/bin/env bash
# End-to-end check for a prebuilt LasTest image. Creates only its own
# containers, network and volume, then removes them.
set -euo pipefail

if [[ -z "${LASTEST_IMAGE:-}" ]]; then
  echo "LASTEST_IMAGE must reference a published image by digest or a local image ID" >&2
  exit 2
fi
if [[ "$LASTEST_IMAGE" != *"@sha256:"* && "$LASTEST_IMAGE" != sha256:* ]]; then
  echo "LASTEST_IMAGE must use an immutable @sha256 digest or local image ID, not a tag" >&2
  exit 2
fi

API="laste2e-api-$$"
WORKER="laste2e-worker-$$"
DNS="laste2e-dns-$$"
VOLUME="laste2e-data-$$"
NETWORK="laste2e-net-$$"
ACCESS_NETWORK="laste2e-access-$$"
PORT="${LASTEST_E2E_PORT:-$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)}"
PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
BASE="http://127.0.0.1:${PORT}"

cleanup() {
  docker rm -f "$API" "$WORKER" "$DNS" >/dev/null 2>&1 || true
  docker volume rm "$VOLUME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker network rm "$ACCESS_NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

wait_ready() {
  for _ in $(seq 1 60); do
    if curl -fsS "${BASE}/api/health/ready" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "API did not become ready" >&2
  docker logs "$API" >&2 || true
  return 1
}

cli() {
  docker exec -i "$API" lastest --data-dir /data "$@"
}

echo "[1/9] isolated network and volume"
docker network create --internal "$NETWORK" >/dev/null
docker network create "$ACCESS_NETWORK" >/dev/null
docker volume create "$VOLUME" >/dev/null

echo "[2/9] start serve and worker as unprivileged processes"
docker run -d --name "$API" --network "$ACCESS_NETWORK" \
  -p "127.0.0.1:${PORT}:8080" \
  -v "${VOLUME}:/data" \
  -e LASTEST_DATA_DIR=/data -e LASTEST_BIND=0.0.0.0:8080 \
  -e LASTEST_INTERNAL_RANGES=172.16.0.0/12 -e LASTEST_LOG_LEVEL=warn \
  --read-only --tmpfs /tmp:size=64m,mode=1777 --cap-drop ALL \
  --security-opt no-new-privileges:true "$LASTEST_IMAGE" serve >/dev/null
docker network connect --alias api.lastest.test "$NETWORK" "$API"
API_IP="$(docker inspect "$API" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["NetworkSettings"]["Networks"][sys.argv[1]]["IPAddress"])' "$NETWORK")"
DNS_CODE="$(cat <<'PY'
import asyncio,os,socket,struct
class DNS(asyncio.DatagramProtocol):
    def connection_made(self,transport): self.transport=transport
    def datagram_received(self,packet,peer):
        offset=12; labels=[]
        while packet[offset]:
            size=packet[offset]; offset+=1
            labels.append(packet[offset:offset+size].decode().lower()); offset+=size
        offset+=1; kind,cls=struct.unpack('!HH',packet[offset:offset+4]); end=offset+4
        exists='.'.join(labels)=='api.lastest.test'
        data=socket.inet_aton(os.environ['API_IP']) if exists and kind==1 else None
        answer=b'' if data is None else b'\xc0\x0c'+struct.pack('!HHIH',1,1,60,4)+data
        response=packet[:2]+struct.pack('!HHHHH',0x8180 if exists else 0x8183,1,int(data is not None),0,0)+packet[12:end]+answer
        self.transport.sendto(response,peer)
async def main():
    await asyncio.get_running_loop().create_datagram_endpoint(DNS,local_addr=('0.0.0.0',5353))
    await asyncio.Future()
asyncio.run(main())
PY
)"
docker run -d --name "$DNS" --network "$NETWORK" --user 10001:10001 \
  --read-only --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges:true \
  -e "API_IP=$API_IP" \
  "${LASTEST_DNS_FIXTURE_IMAGE:-python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89}" \
  python -u -c "$DNS_CODE" >/dev/null
DNS_IP="$(docker inspect "$DNS" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["NetworkSettings"]["Networks"][sys.argv[1]]["IPAddress"])' "$NETWORK")"
docker run -d --name "$WORKER" --network "$NETWORK" \
  -v "${VOLUME}:/data" \
  -e LASTEST_DATA_DIR=/data -e LASTEST_INTERNAL_RANGES=172.16.0.0/12 \
  -e "LASTEST_DNS_WORDLIST_RESOLVER=$DNS_IP:5353" \
  -e LASTEST_LOG_LEVEL=warn --read-only --tmpfs /tmp:size=64m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges:true "$LASTEST_IMAGE" worker >/dev/null
wait_ready

echo "[3/9] create the first administrator through the setup API"
SETUP_CODE="$(cli admin setup-code | python3 -c 'import json,sys; print(json.load(sys.stdin)["code"])')"
printf '%s\n%s\n' "$SETUP_CODE" "$PASSWORD" \
  | python3 -c 'import json,sys; code,password=sys.stdin.read().splitlines(); print(json.dumps({"code":code,"username":"admin","password":password}))' \
  | curl -fsS -X POST "${BASE}/api/auth/setup" -H "Origin: $BASE" \
      -H 'Content-Type: application/json' --data @- >/dev/null
unset SETUP_CODE

echo "[4/9] CLI login and project creation"
cli auth login --username admin --password-stdin --api-url http://127.0.0.1:8080 <<<"$PASSWORD" >/dev/null
PROJECT_JSON="$(cli project create --name e2e-stand --client local --description "isolated e2e")"
PROJECT_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["project"]["id"])' <<<"$PROJECT_JSON")"

echo "[5/9] approve scope for the API container host"
docker exec -i "$API" sh -c 'cat > /tmp/rules.json' <<'JSON'
[
  {"kind": "exact_domain", "value": "api.lastest.test"},
  {"kind": "exact_domain", "value": "lastest.test"},
  {"kind": "cidr", "value": "172.16.0.0/12"}
]
JSON
cli scope update --project "$PROJECT_ID" --rules-file /tmp/rules.json \
  --expected-version 1 --approve >/dev/null

echo "[6/9] run a real HTTP probe against the isolated API"
JOB_JSON="$(cli job submit --project "$PROJECT_ID" --task-type http.probe \
  --params '{"targets":["http://api.lastest.test:8080/api/health/live"],"mode":"url"}' \
  --idempotency-key e2e-http-1)"
JOB_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["id"])' <<<"$JOB_JSON")"
STATUS="queued"
for _ in $(seq 1 60); do
  STATUS_JSON="$(cli job status --id "$JOB_ID")"
  STATUS="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["status"])' <<<"$STATUS_JSON")"
  if [[ "$STATUS" =~ ^(succeeded|partial|failed|cancelled)$ ]]; then
    break
  fi
  sleep 1
done
if [[ "$STATUS" != "succeeded" ]]; then
  echo "job finished with $STATUS" >&2
  docker logs "$WORKER" >&2 || true
  exit 1
fi

echo "[6/9] run dnsx against the isolated API's DNS alias"
DNS_JOB_JSON="$(cli job submit --project "$PROJECT_ID" --task-type dns.wordlist \
  --params '{"domain":"lastest.test","words":["api"],"concurrency":8}' \
  --idempotency-key e2e-dnsx-1)"
DNS_JOB_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["id"])' <<<"$DNS_JOB_JSON")"
DNS_STATUS="queued"
for _ in $(seq 1 60); do
  DNS_STATUS_JSON="$(cli job status --id "$DNS_JOB_ID")"
  DNS_STATUS="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["status"])' <<<"$DNS_STATUS_JSON")"
  if [[ "$DNS_STATUS" =~ ^(succeeded|partial|failed|cancelled)$ ]]; then break; fi
  sleep 1
done
if [[ "$DNS_STATUS" != "succeeded" ]]; then
  echo "dnsx job finished with $DNS_STATUS" >&2
  docker logs "$WORKER" >&2 || true
  exit 1
fi
python3 -c 'import json,sys; j=json.load(sys.stdin)["job"]; r=j["result"]; assert r["engine"]=="dnsx" and r["concurrency"]==8 and r["found"]==["api.lastest.test"]; assert j["artifacts"]' <<<"$DNS_STATUS_JSON"

echo "[7/9] dashboard and report use persisted observations"
cli report export --project "$PROJECT_ID" --format json --output /tmp/report.json
docker exec "$API" sh -eu -c 'grep -q "e2e-stand" /tmp/report.json && grep -q "\"http\"" /tmp/report.json'
docker exec "$API" sh -eu -c 'grep -q "dns.wordlist" /tmp/report.json && grep -q "api.lastest.test" /tmp/report.json'
LOGIN_JSON="$(python3 -c 'import json,sys; print(json.dumps({"username":"admin","password":sys.stdin.read().rstrip("\n"),"client":"cli"}))' <<<"$PASSWORD" \
  | curl -fsS -X POST "${BASE}/api/auth/login" \
      -H 'Content-Type: application/json' --data @-)"
TOKEN="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' <<<"$LOGIN_JSON")"
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "${BASE}/api/projects/${PROJECT_ID}/dashboard" >/dev/null
DNS_ARTIFACT_HREF="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["artifacts"][0]["href"])' <<<"$DNS_STATUS_JSON")"
curl -fsS -H "Authorization: Bearer $TOKEN" "${BASE}${DNS_ARTIFACT_HREF}" \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["format_version"]=="1" and r["engine"]=="dnsx" and r["found"]==["api.lastest.test"]'

echo "[8/9] restart both processes and verify history survives"
docker restart "$WORKER" >/dev/null
docker restart "$API" >/dev/null
wait_ready
PERSISTED="$(cli job status --id "$JOB_ID")"
python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["job"]["status"]=="succeeded"' <<<"$PERSISTED"
cli job status --id "$DNS_JOB_ID" | python3 -c 'import json,sys; j=json.load(sys.stdin)["job"]; assert j["status"]=="succeeded" and j["result"]["found"]==["api.lastest.test"]'

echo "[9/9] verify bundled tools, offline WhatWeb and non-root runtime"
docker run --rm --entrypoint /usr/local/bin/subfinder "$LASTEST_IMAGE" -version
docker run --rm -i --network none --read-only --tmpfs /tmp:size=64m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges:true --entrypoint sh "$LASTEST_IMAGE" -eu <<'SH'
test "$LASTEST_GAU_PATH" = /usr/local/bin/gau
test -r /usr/share/licenses/gau/LICENSE
"$LASTEST_GAU_PATH" --version | grep -F '2.2.4'
test "$LASTEST_NMAP_PATH" = /usr/bin/nmap
test "$LASTEST_PROXYCHAINS_PATH" = /usr/bin/proxychains4
test -x "$LASTEST_NMAP_PATH"
test -x "$LASTEST_PROXYCHAINS_PATH"
"$LASTEST_NMAP_PATH" --version | grep -F 'Nmap version'
"$LASTEST_PROXYCHAINS_PATH" --help 2>&1 | grep -F 'proxychains'
test "$LASTEST_WHATWEB_PATH" = /opt/whatweb/whatweb
test -r /opt/whatweb/LICENSE
test -r /usr/share/licenses/whatweb/source.tar.gz
cd /tmp
printf 'HTTP/1.1 200 Response\r\nX-Jenkins: 2.516.1\r\n\r\n<!doctype html>\n<script src="/jquery-3.7.1.min.js"></script>\n' > response.http
env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp "$LASTEST_WHATWEB_PATH" \
  --plugins=jenkins,jquery --aggression=1 --follow-redirect=never --no-cookies \
  --max-threads=1 --quiet --log-json=- /tmp/response.http > result.json
ruby -rjson -e '
  response, extra = JSON.parse(File.read("result.json"))
  abort "unexpected WhatWeb response" unless response["target"] == "/tmp/response.http" && response["http_status"] == 200 && extra.nil?
  plugins = response.fetch("plugins")
  abort "unexpected WhatWeb fingerprints" unless plugins.keys.sort == %w[JQuery Jenkins] &&
    plugins.dig("Jenkins", "version") == ["2.516.1"] && plugins.dig("JQuery", "version") == ["3.7.1"]
'
SH
cli task-types | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["limitations"]["max_concurrent_jobs"]==4; items=d["task_types"]; assert all(any(item["name"]==name and item["available"] for item in items) for name in ["subdomains.subfinder", "dns.wordlist"]); dns=next(item for item in items if item["name"]=="dns.wordlist"); assert dns["params_schema"]["properties"]["concurrency"]=={"type":"integer","enum":[4,8,16],"default":8}; assert dns["limits"]["timeout_seconds"]==7200'
cli task-types | python3 -c 'import json,sys; task=next(item for item in json.load(sys.stdin)["task_types"] if item["name"]=="urls.passive"); sources=task["params_schema"]["properties"]["sources"]; assert sources["items"]["enum"]==["wayback","commoncrawl","urlscan","virustotal","gau"]; assert sources["default"]==["wayback","commoncrawl"]'
cli task-types | python3 -c 'import json,sys; items=json.load(sys.stdin)["task_types"]; tcp=next(item for item in items if item["name"]=="tcp.connect"); props=tcp["params_schema"]["properties"]; assert props["proxy_attempts"]["default"]==3 and props["proxy_attempts"]["maximum"]==10; assert props["proxy_confirmations"]["default"]==2; assert "proxy_list_id" in props; nmap=next(item for item in items if item["name"]=="nmap.profile"); assert nmap["available"] and nmap["params_schema"]["properties"]["proxy_attempts"]["default"]==3'
docker run --rm --entrypoint sh "$LASTEST_IMAGE" -eu -c \
  'command -v dnsx && ! command -v dnsmap && ! command -v go && ! command -v cargo && ! command -v python3 && ! command -v gcc'
IMAGE_USER="$(docker image inspect --format '{{.Config.User}}' "$LASTEST_IMAGE")"
if [[ "$IMAGE_USER" != "10001:10001" ]]; then
  echo "unexpected runtime user: $IMAGE_USER" >&2
  exit 1
fi

echo "LasTest e2e passed for $LASTEST_IMAGE"
