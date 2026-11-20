#!/usr/bin/env bash
set -Eeuo pipefail
DST_DIR="/usr/local/libexec/scx-lunar/lunar-v3"
if [[ -f "${DST_DIR}/scx_lunar.bpf.o.v30.bak" ]]; then
    cp -f "${DST_DIR}/scx_lunar.bpf.o.v30.bak" "${DST_DIR}/scx_lunar.bpf.o"
    echo "Restored ${DST_DIR}/scx_lunar.bpf.o from backup"
fi
systemctl daemon-reload
systemctl reset-failed scx-lunar.service || true
systemctl restart scx-lunar.service
echo "ROLLBACK_TO_V30_EXECUTED exec=$(systemctl show -P ExecStart scx-lunar.service)"
