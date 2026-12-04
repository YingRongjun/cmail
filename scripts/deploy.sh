#!/usr/bin/env bash
# deploy.sh - one-shot deploy of cmail to rj103 (or $HOST): build, install
# the systemd *user* service, start it, and run the test suites.
# usage: scripts/deploy.sh [user@host] [workdir]
set -euo pipefail

HOST="${1:-rj103}"
DIR="${2:-cmail}"

echo "==> uploading sources to $HOST:~/$DIR"
tar czf - src Makefile config.json tests README.md systemd scripts third_party webapp 2>/dev/null |
    ssh "$HOST" "mkdir -p ~/$DIR && tar xzf - -C ~/$DIR"

echo "==> building"
ssh "$HOST" "cd ~/$DIR && make clean >/dev/null && make"

echo "==> granting CAP_NET_BIND_SERVICE (rebuilds drop file capabilities)"
ssh "$HOST" "cd ~/$DIR && bash scripts/grant_bind.sh"

echo "==> selftest"
ssh "$HOST" "cd ~/$DIR && ./cmailctl selftest"

echo "==> creating users alice/bob (errors OK if they exist)"
ssh "$HOST" "cd ~/$DIR && ./cmailctl -c config.json adduser alice alicepw1 2>/dev/null || true
             cd ~/$DIR && ./cmailctl -c config.json adduser bob bobpw2222 2>/dev/null || true"

echo "==> stopping any legacy (nohup-started) daemon"
ssh "$HOST" "pkill -x cmaild 2>/dev/null; sleep 0.5; true"

echo "==> generating self-signed TLS certificate (if missing)"
ssh "$HOST" "cd ~/$DIR && bash scripts/gen_cert.sh certs rj103"

echo "==> installing systemd user unit"
ssh "$HOST" 'mkdir -p ~/.config/systemd/user
             cp ~/cmail/systemd/cmail.service ~/.config/systemd/user/cmail.service'

echo "==> starting cmail.service (systemctl --user)"
ssh "$HOST" 'export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
             systemctl --user daemon-reload
             systemctl --user enable cmail.service >/dev/null
             systemctl --user restart cmail.service
             echo "cmail.service: $(systemctl --user is-active cmail.service)"'

echo "==> listening sockets (TLS 465/995/993; plaintext disabled)"
ssh "$HOST" "ss -tln | grep -E '465|995|993' || true"

echo "==> best-effort: enable lingering so services survive logout"
ssh "$HOST" "loginctl enable-linger 2>/dev/null || echo '(skipped: needs sudo/polkit)'"

echo "==> running test suite (over implicit TLS)"
ssh "$HOST" "cd ~/$DIR && rm -rf data/users/alice data/users/bob 2>/dev/null || true
             python3 tests/test_suite.py 127.0.0.1 465 995 993 tls"

echo "==> running stdlib client cross-validation (implicit TLS)"
ssh "$HOST" "cd ~/$DIR && python3 tests/stdlib_clients.py 127.0.0.1 465 995 993 tls"

echo "==> running TLS tests (implicit ports; plaintext expected closed)"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_tls.py 127.0.0.1 465 995 993 0 0 0"

echo "==> building web management UI (cmailweb, needs ~/toolchain/go1.22.5)"
ssh "$HOST" "export PATH=\$HOME/toolchain/go1.22.5/bin:\$PATH
             cd ~/$DIR/webapp && go build -o ../cmailweb . && echo built"

echo "==> installing web UI service"
ssh "$HOST" 'export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
             cp ~/cmail/systemd/cmail-web.service ~/.config/systemd/user/
             systemctl --user daemon-reload
             systemctl --user enable cmail-web.service >/dev/null
             systemctl --user restart cmail-web.service
             echo "cmail-web.service: $(systemctl --user is-active cmail-web.service)"'

echo "==> running web UI functional tests (HTTPS UI + POP3 via TLS 995)"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_webui.py 127.0.0.1:8090 995 tls tls"

echo "==> final state: config still TLS-only, plaintext still refused"
ssh "$HOST" "cd ~/$DIR && python3 tests/test_tls.py 127.0.0.1 465 995 993 0 0 0 2>&1 | grep -E 'refused|passed'"

echo "==> done. manage the services with:"
echo "    ssh $HOST 'systemctl --user start|stop|restart|status cmail cmail-web'"
echo "    web UI: http://$HOST:8090/  (ssh $HOST 'journalctl --user -u cmail -f')"
echo "    mail clients: SMTPS 465 / POP3S 995 / IMAPS 993 (TLS only)"
