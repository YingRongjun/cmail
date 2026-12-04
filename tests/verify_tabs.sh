#!/usr/bin/env bash
# one-shot verification: tab restructure + config round-trip through the
# web UI (login → GET /config → merged save → config.json assertions)
set -u
W=/tmp/cmail-web
MAINPID=$(systemctl --user show cmail -p MainPID --value)
export PATH="$HOME/toolchain/go1.22.5/bin:$PATH"

cleanup() {
    P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
    [ -n "$P" ] && kill "$P" 2>/dev/null
    cd / || true
    rm -rf "$W"
}
trap cleanup EXIT

# 0. kill any stray web instance on 18090 (production runs on 8090)
P=$(ss -tlnp | grep ':18090' | grep -oP 'pid=\K[0-9]+' | head -1)
[ -n "$P" ] && { kill "$P"; sleep 0.5; }

rm -rf "$W"; mkdir -p "$W"; cd "$W" || exit 1
python3 -c "
import json
cfg = json.load(open('$HOME/cmail/config.json'))
cfg['tls_cert'] = '/nonexistent.crt'; cfg['tls_key'] = '/nonexistent.key'
cfg['greylist'] = 1; cfg['spam_filter'] = 1
cfg['spam_api_url'] = 'http://127.0.0.1:18081/v1/chat/completions'
cfg['spam_api_key'] = 'testkey'; cfg['spam_api_model'] = 'laya'
cfg['spam_api_timeout'] = 5
json.dump(cfg, open('config.json','w'))"
CRED=$("$HOME/cmail/cmailctl" -c config.json webadmin 2>/dev/null)
WU=$(echo "$CRED" | sed -n 's/^username:[[:space:]]*//p')
WP=$(echo "$CRED" | sed -n 's/^password:[[:space:]]*//p')
export WU WP
nohup "$HOME/cmail/cmailweb" -root "$W" -addr 127.0.0.1:18090 > w.log 2>&1 < /dev/null &
sleep 1.5
tail -1 w.log

python3 - <<'PYINNER'
import os, http.client, re, urllib.parse, json
WU = os.environ["WU"]; WP = os.environ["WP"]
jar = {}
def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", 18090, timeout=8)
    h = {}
    body = None
    if form is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(form)
    if jar:
        h["Cookie"] = "; ".join("%s=%s" % kv for kv in jar.items())
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode(errors="replace")
    loc = r.getheader("Location")
    for raw in (r.msg.get_all("Set-Cookie") or []):
        nm, _, rest = raw.partition("=")
        val = rest.split(";", 1)[0]
        if val and "Max-Age=0" not in raw:
            jar[nm.strip()] = val
    c.close()
    return r.status, data, loc

st, b, loc = req("GET", "/login")
tok = re.search(r'_csrf.{1,4}value="([0-9a-f]{20,128})"', b).group(1)
st, b, loc = req("POST", "/login/post",
                 {"_csrf": tok, "username": WU, "password": WP})
print("login:", loc)
assert loc and "/config" in loc, "login failed"

st, b, l = req("GET", "/config")
tabs = re.findall(r'data-tab="([a-z]+)"', b)
panes = re.findall(r'form id="tab-([a-z]+)"', b)
assert tabs == ["basic", "ports", "security", "model"], tabs
assert panes == tabs, panes
tok = re.search(r'_csrf.{1,4}value="([0-9a-f]{20,128})"', b).group(1)

FIELDS = ["hostname", "domain", "listen_addr", "data_dir", "users_file",
          "smtp_port", "smtps_port", "pop3s_port", "imaps_port",
          "max_mail_size", "tls_cert", "tls_key", "greylist",
          "auth_fail_max", "auth_fail_window", "max_conn_per_ip",
          "max_conns_total", "web_session_ttl", "spam_filter",
          "spam_api_url", "spam_api_key", "spam_api_model",
          "spam_api_timeout"]
form = {"_csrf": tok, "tab": "model"}
missing = []
for f in FIELDS:
    sel = re.search(r'<select name="%s">(.*?)</select>' % f, b, re.S)
    if sel:
        opt = re.search(r'value="([^"]+)" selected', sel.group(1))
        if opt:
            form[f] = opt.group(1)
        continue
    m = re.search(r'name="%s" value="([^"]*)"' % f, b)
    v = m.group(1) if m else None
    if v is None:
        missing.append(f)
    else:
        form[f] = v
print("fields scraped:", len(form) - 2, "missing:", missing or "none")
assert not missing, missing

st, b, loc = req("POST", "/config/save", form)
print("save:", urllib.parse.unquote(loc or ""))
assert "msg=" in (loc or "") and "err=" not in (loc or ""), loc
assert "tab=model" in (loc or ""), "tab not echoed back"

after = json.load(open(os.path.join(os.environ.get("W", "/tmp/cmail-web"),
                                    "config.json")))
bad = []
for k, want in [("greylist", 1), ("spam_filter", 1),
                ("spam_api_key", "testkey"), ("spam_api_timeout", 5)]:
    if after.get(k) != want:
        bad.append("%s=%r want %r" % (k, after.get(k), want))
print("round-trip:", "PASS" if not bad else "FAIL " + "; ".join(bad))
assert not bad
print("TAB RESTRUCTURE VERIFIED")
PYINNER
echo "verification complete"
