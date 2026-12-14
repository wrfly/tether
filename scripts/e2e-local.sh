#!/usr/bin/env bash
set -euo pipefail

# Tether End-to-End Local Integration Verification Script
#
# Runs a real local `wrangler dev` gateway (with isolated D1/KV/DO state),
# compiles and executes the real Go `tether` binary (`login` + `up`), and drives
# the full OAuth 2.1 + Device Flow + Streamable HTTP MCP + Security Boundary +
# Background Bash + Revocation + Zero-Leak Audit verification suite.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKER_DIR="${REPO_ROOT}/worker"
AGENT_DIR="${REPO_ROOT}/agent"

PORT="${E2E_PORT:-18787}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tether-e2e.XXXXXX")"
WRANGLER_STATE="${TMP_DIR}/wrangler-state"
SANDBOX_DIR="${TMP_DIR}/sandbox"
OUTSIDE_FILE="${TMP_DIR}/outside-secret.txt"
AGENT_CONFIG="${TMP_DIR}/tether-config.json"
TETHER_BIN="${TMP_DIR}/bin/tether"
WRANGLER_LOG="${TMP_DIR}/wrangler.log"
LOGIN_LOG="${TMP_DIR}/tether-login.log"
AGENT_LOG="${TMP_DIR}/tether-up.log"
STATE_JSON="${TMP_DIR}/state.json"

WRANGLER_PID=""
LOGIN_PID=""
AGENT_PID=""
KEEP_TMP="${E2E_KEEP_TMP:-0}"

log() {
  printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*"
}

fail() {
  printf '\n[FAIL] %s\n' "$*" >&2
  if [ -f "${WRANGLER_LOG}" ]; then
    printf '\n--- wrangler.log (tail 40) ---\n' >&2
    tail -n 40 "${WRANGLER_LOG}" >&2 || true
  fi
  if [ -f "${AGENT_LOG}" ]; then
    printf '\n--- tether-up.log (tail 40) ---\n' >&2
    tail -n 40 "${AGENT_LOG}" >&2 || true
  fi
  if [ -f "${LOGIN_LOG}" ]; then
    printf '\n--- tether-login.log ---\n' >&2
    cat "${LOGIN_LOG}" >&2 || true
  fi
  exit 1
}

kill_tree() {
  local pid="$1"
  if [ -z "${pid}" ]; then
    return 0
  fi
  # Try killing process group first (works when started via setsid)
  kill -TERM -- "-${pid}" 2>/dev/null || true
  # Also kill direct children recursively in case setsid wasn't available
  if command -v pgrep >/dev/null 2>&1; then
    local children
    children="$(pgrep -P "${pid}" 2>/dev/null || true)"
    for c in ${children}; do
      kill_tree "${c}"
    done
  fi
  kill -TERM "${pid}" 2>/dev/null || true
}

force_kill_tree() {
  local pid="$1"
  if [ -z "${pid}" ]; then
    return 0
  fi
  kill -KILL -- "-${pid}" 2>/dev/null || true
  if command -v pgrep >/dev/null 2>&1; then
    local children
    children="$(pgrep -P "${pid}" 2>/dev/null || true)"
    for c in ${children}; do
      force_kill_tree "${c}"
    done
  fi
  kill -KILL "${pid}" 2>/dev/null || true
}

cleanup() {
  local exit_code=$?
  set +e
  for pid in "${LOGIN_PID}" "${AGENT_PID}" "${WRANGLER_PID}"; do
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
      kill_tree "${pid}"
    fi
  done
  sleep 0.5
  for pid in "${LOGIN_PID}" "${AGENT_PID}" "${WRANGLER_PID}"; do
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
      force_kill_tree "${pid}"
    fi
  done
  wait "${LOGIN_PID}" 2>/dev/null || true
  wait "${AGENT_PID}" 2>/dev/null || true
  wait "${WRANGLER_PID}" 2>/dev/null || true

  if [ "${KEEP_TMP}" != "1" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  else
    printf '\n[INFO] Preserved temp dir: %s\n' "${TMP_DIR}"
  fi
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

for cmd in go npx curl python3; do
  command -v "${cmd}" >/dev/null 2>&1 || fail "Missing required command: ${cmd}"
done

mkdir -p "${WRANGLER_STATE}" "${SANDBOX_DIR}" "$(dirname "${TETHER_BIN}")"
printf 'TOP_SECRET_OUTSIDE_CONTENT_DO_NOT_LEAK\n' > "${OUTSIDE_FILE}"
ln -s "${OUTSIDE_FILE}" "${SANDBOX_DIR}/escape-link"

log "1/8 Building real Go tether binary -> ${TETHER_BIN}"
(cd "${AGENT_DIR}" && go build -o "${TETHER_BIN}" ./cmd/tether)
"${TETHER_BIN}" version

log "2/8 Applying local D1 migrations into isolated state (${WRANGLER_STATE})"
(
  cd "${WORKER_DIR}"
  npx wrangler d1 migrations apply tether-db --local --persist-to "${WRANGLER_STATE}"
) > "${TMP_DIR}/migrate.log" 2>&1 || {
  cat "${TMP_DIR}/migrate.log" >&2
  fail "D1 migration failed"
}

log "3/8 Starting local wrangler dev on ${BASE_URL} (DEV_MODE=true)"
WRANGLER_CMD=(
  npx wrangler dev
  --local
  --ip 127.0.0.1
  --port "${PORT}"
  --persist-to "${WRANGLER_STATE}"
  --var "DEV_MODE:true"
  --var "GATEWAY_PUBLIC_URL:${BASE_URL}"
  --var "SESSION_SECRET:e2e-local-session-secret-0123456789abcdef"
)
if command -v setsid >/dev/null 2>&1; then
  (cd "${WORKER_DIR}" && exec setsid "${WRANGLER_CMD[@]}") > "${WRANGLER_LOG}" 2>&1 &
else
  (cd "${WORKER_DIR}" && exec "${WRANGLER_CMD[@]}") > "${WRANGLER_LOG}" 2>&1 &
fi
WRANGLER_PID=$!

# Wait for /health readiness
ready=0
for _ in $(seq 1 60); do
  if ! kill -0 "${WRANGLER_PID}" 2>/dev/null; then
    fail "wrangler dev exited prematurely"
  fi
  if curl -fsS "${BASE_URL}/health" 2>/dev/null | grep -q '"ok":true'; then
    ready=1
    break
  fi
  sleep 0.5
done
[ "${ready}" -eq 1 ] || fail "wrangler dev did not become healthy within 30s"
log "Gateway healthy at ${BASE_URL}/health"

log "4/8 Verifying unauthenticated /mcp 401 + RFC 9728 + OAuth 2.1 (DCR + 6KB state + PKCE S256)"
python3 - "${BASE_URL}" "${STATE_JSON}" <<'PY'
import base64
import hashlib
import http.cookiejar
import json
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

base_url = sys.argv[1].rstrip("/")
state_path = sys.argv[2]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), NoRedirect())

def req(method, path, data=None, headers=None):
    url = path if path.startswith("http") else f"{base_url}{path}"
    hdrs = dict(headers or {})
    body = None
    if isinstance(data, (dict, list)):
        body = json.dumps(data).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(data, str):
        body = data.encode("utf-8")
    elif isinstance(data, bytes):
        body = data
    r = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        resp = opener.open(r, timeout=20)
        return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8", errors="replace")

# (a) Unauthenticated POST /mcp -> 401 + RFC 9728 WWW-Authenticate
status, headers, _ = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
assert status == 401, f"Expected 401 for unauth POST /mcp, got {status}"
www_auth = next((v for k, v in headers.items() if k.lower() == "www-authenticate"), "")
assert "Bearer" in www_auth and "resource_metadata=" in www_auth, f"Missing RFC 9728 WWW-Authenticate: {www_auth}"
assert "/.well-known/oauth-protected-resource" in www_auth, f"Unexpected resource_metadata: {www_auth}"
print(f"  [OK] Unauth POST /mcp -> 401, WWW-Authenticate: {www_auth}")

# Streamable HTTP method enforcement: GET /mcp -> 405, DELETE /mcp -> 204
st_get, _, _ = req("GET", "/mcp")
st_del, _, _ = req("DELETE", "/mcp")
assert st_get == 405 and st_del == 204, f"Unexpected GET/DELETE /mcp statuses: {st_get}/{st_del}"
print("  [OK] Streamable HTTP GET /mcp -> 405, DELETE /mcp -> 204")

# Verify RFC 9728 and RFC 8414 discovery endpoints
for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"):
    st, _, body = req("GET", path)
    assert st == 200, f"Discovery {path} failed: {st}"
    doc = json.loads(body)
    assert isinstance(doc, dict)
print("  [OK] RFC 9728 & RFC 8414 discovery endpoints return 200")

# (b) Dynamic Client Registration
redirect_uri = "http://127.0.0.1:43210/gemini/callback"
st, _, body = req("POST", "/oauth/register", {
    "client_name": "Gemini E2E Client",
    "redirect_uris": [redirect_uri],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
})
assert st in (200, 201), f"DCR failed ({st}): {body}"
dcr = json.loads(body)
client_id = dcr["client_id"]
print(f"  [OK] DCR registered client_id={client_id}")

# Generate PKCE S256 and 6KB (6144 bytes) state
code_verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
code_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
raw_state = "gemini_state_6kb_" + ("A1b2C3d4E5f6G7h8" * 383)
# Pad/trim to exactly 6144 bytes
raw_state = (raw_state + "X" * 6144)[:6144]
assert len(raw_state.encode("utf-8")) == 6144

auth_query = urllib.parse.urlencode({
    "response_type": "code",
    "client_id": client_id,
    "redirect_uri": redirect_uri,
    "scope": "mcp:tools",
    "state": raw_state,
    "code_challenge": code_challenge,
    "code_challenge_method": "S256",
})
st, _, html = req("GET", f"/authorize?{auth_query}")
assert st == 200, f"GET /authorize failed ({st}): {html[:300]}"
m = re.search(r'name="txn_id"\s+value="([^"]+)"', html)
assert m, "Could not extract txn_id from /authorize sign-in page"
txn_id = m.group(1)

# DEV_MODE login carrying txn_id
form_body = urllib.parse.urlencode({
    "email": "e2e@tether.local",
    "name": "E2E Tester",
    "provider": "github",
    "txn_id": txn_id,
})
st, headers, body = req(
    "POST",
    "/auth/dev/login",
    form_body,
    headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": base_url},
)
assert st == 302, f"POST /auth/dev/login failed ({st}): {body[:300]}"
loc = next((v for k, v in headers.items() if k.lower() == "location"), "")
assert f"/authorize/consent?txn={txn_id}" in loc, f"Unexpected redirect after dev login: {loc}"

# Load consent page & extract csrf_token
st, _, consent_html = req("GET", loc)
assert st == 200, f"GET consent failed ({st}): {consent_html[:300]}"
m_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', consent_html)
assert m_csrf, "Could not extract csrf_token from consent page"
consent_csrf = m_csrf.group(1)

# Approve OAuth authorization
approve_body = urllib.parse.urlencode({
    "txn_id": txn_id,
    "csrf_token": consent_csrf,
    "decision": "approve",
})
st, headers, body = req(
    "POST",
    "/authorize",
    approve_body,
    headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": base_url},
)
assert st == 302, f"POST /authorize approve failed ({st}): {body[:300]}"
callback_loc = next((v for k, v in headers.items() if k.lower() == "location"), "")
parsed_cb = urllib.parse.urlparse(callback_loc)
cb_qs = urllib.parse.parse_qs(parsed_cb.query)
assert parsed_cb.scheme == "http" and parsed_cb.netloc == "127.0.0.1:43210", f"Bad callback URL: {callback_loc[:120]}"
auth_code = cb_qs.get("code", [""])[0]
returned_state = cb_qs.get("state", [""])[0]
assert auth_code, f"Missing authorization code in callback: {callback_loc[:120]}"
assert returned_state == raw_state, f"6KB state mismatch: len(returned)={len(returned_state)} vs len(raw)={len(raw_state)}"
print(f"  [OK] OAuth /authorize returned exact 6,144-byte state intact")

# Exchange authorization code + PKCE code_verifier for access_token
token_body = urllib.parse.urlencode({
    "grant_type": "authorization_code",
    "code": auth_code,
    "redirect_uri": redirect_uri,
    "client_id": client_id,
    "code_verifier": code_verifier,
})
st, _, body = req(
    "POST",
    "/oauth/token",
    token_body,
    headers={"Content-Type": "application/x-www-form-urlencoded"},
)
assert st == 200, f"POST /oauth/token failed ({st}): {body}"
tok = json.loads(body)
access_token = tok["access_token"]
assert access_token and tok.get("token_type", "").lower() == "bearer", f"Unexpected token payload: {tok}"
print(f"  [OK] Exchanged PKCE auth code for Bearer access_token (refresh_token={'yes' if tok.get('refresh_token') else 'no'})")

# Verify dashboard routes (both / and /dashboard) with authenticated session
for dash_path in ("/", "/dashboard"):
    st_dash, _, dash_html = req("GET", dash_path)
    assert st_dash == 200 and "Tether" in dash_html, f"GET {dash_path} failed: {st_dash}"
print("  [OK] Authenticated dashboard routes GET / and GET /dashboard return 200")

# Persist cookies & access_token for subsequent steps
cookies_dict = {c.name: c.value for c in cj}
assert "tether_session" in cookies_dict and "tether_csrf" in cookies_dict, f"Missing session/csrf cookies: {list(cookies_dict)}"
with open(state_path, "w", encoding="utf-8") as f:
    json.dump({
        "access_token": access_token,
        "cookies": cookies_dict,
    }, f)
PY

log "5/8 Running real Go 'tether login' and approving via /device with session Cookie + CSRF"
"${TETHER_BIN}" login --gateway "${BASE_URL}" --name "e2e-box" --config "${AGENT_CONFIG}" > "${LOGIN_LOG}" 2>&1 &
LOGIN_PID=$!

USER_CODE=""
for _ in $(seq 1 40); do
  if [ -f "${LOGIN_LOG}" ]; then
    USER_CODE="$(sed -n 's/.*Verification code: \([A-Z0-9-]*\).*/\1/p' "${LOGIN_LOG}" | head -n 1 || true)"
    if [ -n "${USER_CODE}" ]; then
      break
    fi
  fi
  if ! kill -0 "${LOGIN_PID}" 2>/dev/null; then
    fail "tether login exited before printing Verification code"
  fi
  sleep 0.25
done
[ -n "${USER_CODE}" ] || fail "Timed out waiting for tether login to print Verification code"
printf '  [OK] tether login requested device code: %s\n' "${USER_CODE}"

python3 - "${BASE_URL}" "${STATE_JSON}" "${USER_CODE}" <<'PY'
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

base_url, state_path, user_code = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
state = json.load(open(state_path, encoding="utf-8"))
cookie_header = "; ".join(f"{k}={v}" for k, v in state["cookies"].items())

def req(method, path, data=None, headers=None):
    hdrs = {"Cookie": cookie_header}
    if headers:
        hdrs.update(headers)
    body = data.encode("utf-8") if isinstance(data, str) else data
    r = urllib.request.Request(f"{base_url}{path}", data=body, headers=hdrs, method=method)
    try:
        resp = urllib.request.urlopen(r, timeout=15)
        return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")

st, html = req("GET", f"/device?code={urllib.parse.quote(user_code)}")
assert st == 200, f"GET /device?code={user_code} failed ({st}): {html[:300]}"
m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
assert m, "Could not extract csrf_token from /device approval page"
csrf_token = m.group(1)

form_body = urllib.parse.urlencode({
    "user_code": user_code,
    "decision": "approve",
    "device_name": "e2e-box",
    "csrf_token": csrf_token,
})
st, body = req(
    "POST",
    "/device",
    form_body,
    headers={
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": base_url,
        "Accept": "application/json",
    },
)
assert st == 200, f"POST /device approve failed ({st}): {body[:300]}"
res = json.loads(body)
assert res.get("ok") is True and res.get("status") == "approved", f"Unexpected /device response: {res}"
print(f"  [OK] Approved device code {user_code} via POST /device")
PY

# Wait for tether login to redeem device_token and exit cleanly
login_done=0
for _ in $(seq 1 60); do
  if ! kill -0 "${LOGIN_PID}" 2>/dev/null; then
    wait "${LOGIN_PID}" || fail "tether login exited with non-zero status"
    LOGIN_PID=""
    login_done=1
    break
  fi
  sleep 0.5
done
[ "${login_done}" -eq 1 ] || fail "tether login did not finish within 30s after approval"

[ -f "${AGENT_CONFIG}" ] || fail "Agent config file was not written: ${AGENT_CONFIG}"
if stat -c '%a' "${AGENT_CONFIG}" >/dev/null 2>&1; then
  CFG_MODE="$(stat -c '%a' "${AGENT_CONFIG}")"
else
  CFG_MODE="$(stat -f '%Lp' "${AGENT_CONFIG}")"
fi
[ "${CFG_MODE}" = "600" ] || fail "Expected config file mode 600, got ${CFG_MODE}"
printf '  [OK] tether login saved %s with mode %s\n' "${AGENT_CONFIG}" "${CFG_MODE}"

log "6/8 Starting real Go 'tether up --dir ${SANDBOX_DIR}'"
if command -v setsid >/dev/null 2>&1; then
  setsid "${TETHER_BIN}" up --dir "${SANDBOX_DIR}" --config "${AGENT_CONFIG}" > "${AGENT_LOG}" 2>&1 &
else
  "${TETHER_BIN}" up --dir "${SANDBOX_DIR}" --config "${AGENT_CONFIG}" > "${AGENT_LOG}" 2>&1 &
fi
AGENT_PID=$!

connected=0
for _ in $(seq 1 40); do
  if ! kill -0 "${AGENT_PID}" 2>/dev/null; then
    fail "tether up exited prematurely"
  fi
  if grep -q "connected to tether gateway" "${AGENT_LOG}" 2>/dev/null; then
    connected=1
    break
  fi
  sleep 0.25
done
[ "${connected}" -eq 1 ] || fail "tether up did not connect within 10s"
printf '  [OK] tether up connected (pid=%s)\n' "${AGENT_PID}"

log "7/8 Executing full MCP Streamable HTTP suite (8 tools, security boundaries, >15s background bash & cancel)"
python3 - "${BASE_URL}" "${STATE_JSON}" "${AGENT_CONFIG}" "${SANDBOX_DIR}" <<'PY'
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

base_url, state_path, agent_cfg_path, sandbox_dir = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3], sys.argv[4]
state = json.load(open(state_path, encoding="utf-8"))
access_token = state["access_token"]
agent_cfg = json.load(open(agent_cfg_path, encoding="utf-8"))
device_id = agent_cfg["device_id"]
assert agent_cfg["device_token"].startswith("tth_"), "device_token missing tth_ prefix"

rpc_id = 0

def mcp_post(payload, timeout=30):
    data = json.dumps(payload).encode("utf-8")
    r = urllib.request.Request(
        f"{base_url}/mcp",
        data=data,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        resp = urllib.request.urlopen(r, timeout=timeout)
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise AssertionError(f"MCP HTTP error {e.code}: {body}")

def call_tool(name, arguments, timeout=30):
    global rpc_id
    rpc_id += 1
    st, res = mcp_post({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }, timeout=timeout)
    assert st == 200, f"tools/call {name} returned HTTP {st}"
    assert "result" in res, f"tools/call {name} returned error: {res}"
    result = res["result"]
    text = result["content"][0]["text"]
    return bool(result.get("isError")), text

# 1. initialize
rpc_id += 1
st, res = mcp_post({
    "jsonrpc": "2.0",
    "id": rpc_id,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "gemini-e2e", "version": "1.0.0"},
    },
})
assert st == 200 and res["result"]["serverInfo"]["name"] == "tether-gateway", f"initialize failed: {res}"
print("  [OK] MCP initialize succeeded")

# 2. notifications/initialized -> 202
st, res = mcp_post({"jsonrpc": "2.0", "method": "notifications/initialized"})
assert st == 202 and res is None, f"notifications/initialized expected 202 empty, got {st} {res}"
print("  [OK] MCP notifications/initialized -> 202")

# 3. tools/list -> verify all 8 tools + readOnlyHint / destructiveHint annotations
rpc_id += 1
st, res = mcp_post({"jsonrpc": "2.0", "id": rpc_id, "method": "tools/list"})
assert st == 200
tools = {t["name"]: t for t in res["result"]["tools"]}
expected_annotations = {
    "list_machines": (True, False),
    "read": (True, False),
    "glob": (True, False),
    "grep": (True, False),
    "bash_status": (True, False),
    "write": (False, True),
    "edit": (False, True),
    "bash": (False, True),
}
assert set(tools.keys()) == set(expected_annotations.keys()), f"Tool set mismatch: {set(tools.keys())}"
for tname, (ro, dest) in expected_annotations.items():
    ann = tools[tname].get("annotations", {})
    assert ann.get("readOnlyHint") is ro and ann.get("destructiveHint") is dest, (
        f"Tool {tname} annotations mismatch: {ann}"
    )
print("  [OK] MCP tools/list verified all 8 tools and readOnlyHint/destructiveHint annotations")

# 4. list_machines -> real online Go agent
is_err, text = call_tool("list_machines", {})
assert not is_err, f"list_machines failed: {text}"
machines = json.loads(text)["machines"]
matched = [m for m in machines if m["device_id"] == device_id]
assert len(matched) == 1 and matched[0]["online"] is True and matched[0]["name"] == "e2e-box", f"Unexpected machines: {machines}"
print(f"  [OK] list_machines sees online Go agent e2e-box ({device_id})")

# 5. write -> read -> edit -> glob -> grep
secret_marker = "SECRET_FILE_CONTENT_E2E_MARKER_12345"
edited_marker = "EDITED_CONTENT_E2E_MARKER_67890"

is_err, text = call_tool("write", {
    "path": "sub/demo.txt",
    "content": f"line one\n{secret_marker}\nline three\n",
    "create_dirs": True,
    "reason": "E2E test: create demo file",
})
assert not is_err, f"write failed: {text}"
print("  [OK] write created sub/demo.txt")

is_err, text = call_tool("read", {"path": "sub/demo.txt", "offset": 1, "limit": 20})
assert not is_err, f"read failed: {text}"
assert "1: line one" in text and f"2: {secret_marker}" in text and "3: line three" in text, f"Unexpected read output: {text}"
print("  [OK] read returned 1-based numbered lines")

is_err, text = call_tool("edit", {
    "path": "sub/demo.txt",
    "old_string": secret_marker,
    "new_string": edited_marker,
    "reason": "E2E test: replace marker",
})
assert not is_err, f"edit failed: {text}"
assert "--- a/sub/demo.txt" in text and "+++ b/sub/demo.txt" in text and f"-{secret_marker}" in text and f"+{edited_marker}" in text, (
    f"Unexpected unified diff: {text}"
)
print("  [OK] edit performed exact replacement and returned unified diff")

is_err, text = call_tool("glob", {"pattern": "**/*.txt"})
assert not is_err and "sub/demo.txt" in text, f"glob failed: {text}"
print("  [OK] glob matched sub/demo.txt")

is_err, text = call_tool("grep", {"pattern": edited_marker, "glob": "*.txt"})
assert not is_err and "sub/demo.txt:2:" in text and edited_marker in text, f"grep failed: {text}"
print("  [OK] grep matched edited line in sub/demo.txt")

# 6. Security boundaries: ../ traversal and symlink escape
is_err, text = call_tool("read", {"path": "../outside-secret.txt"})
assert is_err and "[PATH_OUTSIDE_ROOT]" in text, f"Expected PATH_OUTSIDE_ROOT for ../, got is_err={is_err} text={text}"
print("  [OK] Security boundary blocked ../ traversal with PATH_OUTSIDE_ROOT")

is_err, text = call_tool("read", {"path": "escape-link"})
assert is_err and "[PATH_OUTSIDE_ROOT]" in text, f"Expected PATH_OUTSIDE_ROOT for symlink, got is_err={is_err} text={text}"
print("  [OK] Security boundary blocked external symlink with PATH_OUTSIDE_ROOT")

# 7. Fast bash command
is_err, text = call_tool("bash", {
    "command": "echo BASH_FAST_HELLO_MARKER",
    "reason": "E2E test: fast bash command",
})
assert not is_err, f"fast bash failed: {text}"
assert "[completed]" in text and "exit_code=0" in text and "BASH_FAST_HELLO_MARKER" in text, f"Unexpected fast bash output: {text}"
print("  [OK] fast bash completed synchronously with exit_code=0")

# 8. Long bash command (>15s default wait -> auto background promotion -> bash_status -> cancel -> zero orphan sleep)
print("  ... running >15s bash command to verify default 15s auto-background promotion ...")
t0 = time.monotonic()
is_err, text = call_tool("bash", {
    "command": "echo BASH_BG_START_MARKER; sleep 25 & spid=$!; echo SLEEP_PID=$spid; wait $spid; echo BASH_BG_END_MARKER",
    "reason": "E2E test: >15s auto-background promotion and cancel",
}, timeout=35)
elapsed = time.monotonic() - t0
assert not is_err, f"long bash failed: {text}"
assert elapsed >= 14.5, f"Expected >=15s wait before background promotion, elapsed={elapsed:.2f}s"
assert "[running]" in text, f"Expected [running] status after 15s, got: {text}"
m_job = re.search(r"job_id=(job_[0-9a-f]+)", text)
assert m_job, f"Missing job_id in bash output: {text}"
job_id = m_job.group(1)
m_pid = re.search(r"SLEEP_PID=(\d+)", text)
assert m_pid, f"Missing SLEEP_PID in bash output: {text}"
sleep_pid = int(m_pid.group(1))

# Confirm sleep process is genuinely running in background right now
os.kill(sleep_pid, 0)
print(f"  [OK] bash promoted to background after {elapsed:.1f}s (job_id={job_id}, sleep_pid={sleep_pid} alive)")

# Query bash_status for output while still running
is_err, status_text = call_tool("bash_status", {"job_id": job_id, "stdout_offset": 0})
assert not is_err, f"bash_status read failed: {status_text}"
assert "[running]" in status_text and "BASH_BG_START_MARKER" in status_text, f"Unexpected bash_status output: {status_text}"
print(f"  [OK] bash_status returned running output for {job_id}")

# Cancel background job via bash_status(cancel=true)
is_err, cancel_text = call_tool("bash_status", {"job_id": job_id, "cancel": True})
assert not is_err, f"bash_status cancel failed: {cancel_text}"
assert "[cancelled]" in cancel_text, f"Expected [cancelled], got: {cancel_text}"

# Verify sleep child process is completely gone (zero orphan sleep)
alive = True
for _ in range(20):
    try:
        os.kill(sleep_pid, 0)
        time.sleep(0.1)
    except ProcessLookupError:
        alive = False
        break
assert not alive, f"Orphan sleep process {sleep_pid} is still alive after cancel!"
print(f"  [OK] bash_status(cancel=true) terminated job {job_id} and verified sleep_pid={sleep_pid} is gone")
PY

log "8/8 Revoking device (close 4001) & auditing D1 / DO SQLite / /api/audit for zero payload leakage"
python3 - "${BASE_URL}" "${STATE_JSON}" "${AGENT_CONFIG}" <<'PY'
import json
import sys
import urllib.error
import urllib.request

base_url, state_path, agent_cfg_path = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
state = json.load(open(state_path, encoding="utf-8"))
agent_cfg = json.load(open(agent_cfg_path, encoding="utf-8"))
device_id = agent_cfg["device_id"]
cookie_header = "; ".join(f"{k}={v}" for k, v in state["cookies"].items())
csrf_token = state["cookies"]["tether_csrf"]

r = urllib.request.Request(
    f"{base_url}/api/devices/{device_id}",
    headers={
        "Cookie": cookie_header,
        "Origin": base_url,
        "X-CSRF-Token": csrf_token,
    },
    method="DELETE",
)
resp = urllib.request.urlopen(r, timeout=15)
body = json.loads(resp.read().decode("utf-8"))
assert resp.status == 200 and body.get("revoked") is True and body.get("device_id") == device_id, f"Revoke failed: {body}"
print(f"  [OK] DELETE /api/devices/{device_id} revoked device")
PY

# Verify tether up receives 4001 and exits immediately without reconnecting
agent_exited=0
agent_rc=0
for _ in $(seq 1 40); do
  if ! kill -0 "${AGENT_PID}" 2>/dev/null; then
    set +e
    wait "${AGENT_PID}"
    agent_rc=$?
    set -e
    AGENT_PID=""
    agent_exited=1
    break
  fi
  sleep 0.25
done
[ "${agent_exited}" -eq 1 ] || fail "tether up did NOT exit after device revocation (possible reconnect loop)"
[ "${agent_rc}" -ne 0 ] || fail "Expected non-zero exit code from tether up on revocation, got 0"
grep -Eiq "revoked|4001" "${AGENT_LOG}" || fail "tether up log missing revocation/4001 reason"
printf '  [OK] tether up exited immediately on revocation (rc=%d, stopped reconnecting)\n' "${agent_rc}"

# Verify /api/audit + local D1 & DO SQLite files contain metadata only (ZERO payload leaks)
python3 - "${BASE_URL}" "${STATE_JSON}" "${AGENT_CONFIG}" "${WRANGLER_STATE}" <<'PY'
import glob
import json
import os
import sqlite3
import sys
import urllib.request

base_url, state_path, agent_cfg_path, wrangler_state = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3], sys.argv[4]
state = json.load(open(state_path, encoding="utf-8"))
agent_cfg = json.load(open(agent_cfg_path, encoding="utf-8"))
device_id = agent_cfg["device_id"]
device_token = agent_cfg["device_token"]
cookie_header = "; ".join(f"{k}={v}" for k, v in state["cookies"].items())

sensitive_markers = [
    "SECRET_FILE_CONTENT_E2E_MARKER_12345",
    "EDITED_CONTENT_E2E_MARKER_67890",
    "TOP_SECRET_OUTSIDE_CONTENT_DO_NOT_LEAK",
    "BASH_FAST_HELLO_MARKER",
    "BASH_BG_START_MARKER",
    "BASH_BG_END_MARKER",
    "sub/demo.txt",
    "outside-secret.txt",
    device_token,
]

# 1. Check /api/audit
r = urllib.request.Request(f"{base_url}/api/audit?limit=100", headers={"Cookie": cookie_header})
resp = urllib.request.urlopen(r, timeout=15)
raw_audit = resp.read().decode("utf-8")
audit = json.loads(raw_audit)
entries = audit.get("entries", [])
tool_names = {e["tool_name"] for e in entries}
required_tools = {"list_machines", "write", "read", "edit", "glob", "grep", "bash", "bash_status"}
missing = required_tools - tool_names
assert not missing, f"Missing tools in /api/audit: {missing} (got {tool_names})"
error_codes = {e.get("error_code") for e in entries}
assert "PATH_OUTSIDE_ROOT" in error_codes, f"Expected PATH_OUTSIDE_ROOT in /api/audit error_codes: {error_codes}"

for marker in sensitive_markers:
    assert marker not in raw_audit, f"LEAK DETECTED in /api/audit response: {marker}"
print(f"  [OK] /api/audit recorded {len(entries)} metadata-only entries across all 8 tools with ZERO payload leaks")

# 2. Inspect local D1 & DO SQLite files directly
sqlite_files = glob.glob(os.path.join(wrangler_state, "**", "*.sqlite"), recursive=True)
assert sqlite_files, f"No sqlite files found under {wrangler_state}"

found_d1_devices = False
found_do_audit = False

for db_path in sqlite_files:
    conn = sqlite3.connect(db_path)
    try:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "devices" in tables:
            found_d1_devices = True
            row = conn.execute("SELECT id, revoked_at, token_hash FROM devices WHERE id = ?", (device_id,)).fetchone()
            assert row is not None and row[1] is not None, f"D1 device {device_id} not marked revoked: {row}"
            assert row[2] != device_token, "D1 stored plaintext device_token!"
        if "audit_logs" in tables:
            found_do_audit = True
            rows = conn.execute("SELECT * FROM audit_logs").fetchall()
            assert len(rows) >= len(required_tools), f"Expected audit_logs rows in DO SQLite, got {len(rows)}"
            dumped = json.dumps(rows)
            for marker in sensitive_markers:
                assert marker not in dumped, f"LEAK DETECTED in DO SQLite audit_logs: {marker}"
        # Scan all user tables in this sqlite DB for sensitive markers
        for tbl in tables:
            if tbl.startswith("sqlite_") or tbl.startswith("_cf_"):
                continue
            rows = conn.execute(f'SELECT * FROM "{tbl}"').fetchall()
            dumped = repr(rows)
            for marker in sensitive_markers:
                assert marker not in dumped, f"LEAK DETECTED in {os.path.basename(db_path)}.{tbl}: {marker}"
    finally:
        conn.close()

assert found_d1_devices, "Did not find local D1 devices table"
assert found_do_audit, "Did not find local DO audit_logs table"
print("  [OK] Local D1 & UserHubDO SQLite inspected: device revoked, token hashed, ZERO content/output leaks")
PY

log "ALL E2E CHECKS PASSED!"
