#!/usr/bin/env bash
set -Eeuo pipefail

SRC_DIR="/home/deck/Проекты/claw-scheduler/scx_lunar_v3"
SRC_BPF="${SRC_DIR}/build/scx_lunar.bpf.o"
DST_DIR="/usr/local/libexec/scx-lunar/lunar-v3"
DST_BPF="${DST_DIR}/scx_lunar.bpf.o"
BAK_BPF="${DST_DIR}/scx_lunar.bpf.o.v30.bak"
LUNARCTL="${DST_DIR}/lunarctl"
ROLLBACK_SCRIPT="${SRC_DIR}/rollback-to-v30.sh"
RESCUE_UNIT="scx-lunar-v31-rescue"

V30_BPF_SHA="4da9074dc4ebd8789b9a800ac5ca39f49416bda10ef3f6ed56df5ea2706d93d4"
V31_BPF_SHA="2b98bced1f729fbd94c294e43d7975dfd4b4848f917cd4d7784db28d0dfa8168"
BIN_SHA="ed0f46d5ce9276e0da3a177767e332d13b7f1c0af46770c89786ec1238689408"

hash_file() {
    sha256sum "$1" | cut -d' ' -f1
}

[[ "$(hostname)" == "Xess" && "${EUID}" -eq 0 ]] || {
    echo "ERROR: run as root on Xess (e.g. sudo $0)" >&2
    exit 2
}

[[ "$(cat /sys/devices/system/cpu/online)" == "0-7" ]] || {
    echo "ERROR: unexpected CPU online mask ($(cat /sys/devices/system/cpu/online))" >&2
    exit 3
}

[[ "$(hash_file "${SRC_BPF}")" == "${V31_BPF_SHA}" ]] || {
    echo "ERROR: SHA256 mismatch on ${SRC_BPF} (expected ${V31_BPF_SHA}, got $(hash_file "${SRC_BPF}"))" >&2
    exit 3
}

[[ "$(hash_file "${LUNARCTL}")" == "${BIN_SHA}" ]] || {
    echo "ERROR: SHA256 mismatch on ${LUNARCTL}" >&2
    exit 3
}

echo "=== 1. Kernel BPF Verifier Check on v3.1 object ==="
"${LUNARCTL}" verify "${SRC_BPF}"
echo "Kernel BPF verifier passed successfully for ${SRC_BPF}"

echo "=== 2. Backup current v3.0 BPF object ==="
if [[ -f "${DST_BPF}" ]]; then
    CURR_SHA="$(hash_file "${DST_BPF}")"
    if [[ "${CURR_SHA}" == "${V30_BPF_SHA}" ]]; then
        cp -f "${DST_BPF}" "${BAK_BPF}"
        echo "Backed up v3.0 BPF object (${V30_BPF_SHA}) to ${BAK_BPF}"
    elif [[ -f "${BAK_BPF}" && "$(hash_file "${BAK_BPF}")" == "${V30_BPF_SHA}" ]]; then
        echo "Valid v3.0 backup already present at ${BAK_BPF}"
    else
        echo "WARNING: current ${DST_BPF} has unexpected SHA ${CURR_SHA}, creating backup anyway"
        cp -f "${DST_BPF}" "${BAK_BPF}"
    fi
fi

cat > "${ROLLBACK_SCRIPT}" <<'RB'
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
RB
chmod 0755 "${ROLLBACK_SCRIPT}"
echo "Rollback script prepared at ${ROLLBACK_SCRIPT}"

echo "=== 3. Arm 90s rescue timer & install v3.1 ==="
systemctl stop "${RESCUE_UNIT}.timer" "${RESCUE_UNIT}.service" 2>/dev/null || true
systemd-run --quiet --unit="${RESCUE_UNIT}" --collect --on-active=90s /bin/bash "${ROLLBACK_SCRIPT}"
echo "Armed 90s rescue unit ${RESCUE_UNIT}"

rollback_and_fail() {
    echo "ERROR: v3.1 activation failed, rolling back to v3.0..." >&2
    bash "${ROLLBACK_SCRIPT}" || true
    systemctl stop "${RESCUE_UNIT}.timer" "${RESCUE_UNIT}.service" 2>/dev/null || true
    exit 4
}

# Install v3.1 object
install -o root -g root -m 0644 "${SRC_BPF}" "${DST_BPF}"
[[ "$(hash_file "${DST_BPF}")" == "${V31_BPF_SHA}" ]] || {
    echo "ERROR: Installed file hash mismatch" >&2
    rollback_and_fail
}

echo "=== 4. Restart scx-lunar.service and verify ==="
BEGIN_TS="$(date -Is)"
systemctl reset-failed scx-lunar.service || true
systemctl restart scx-lunar.service || rollback_and_fail

echo "Waiting 12s for telemetry and stability..."
sleep 12

PID="$(systemctl show -P MainPID scx-lunar.service)"
[[ "$(systemctl is-active scx-lunar.service)" == "active" ]] || rollback_and_fail
[[ "$(systemctl show -P NRestarts scx-lunar.service)" == "0" ]] || rollback_and_fail
[[ "$(cat /sys/kernel/sched_ext/state)" == "enabled" ]] || rollback_and_fail
[[ "$(cat /sys/kernel/sched_ext/root/ops)" == "scx_lunar" ]] || rollback_and_fail
[[ "$(readlink -f "/proc/${PID}/exe")" == "${LUNARCTL}" ]] || rollback_and_fail

LOG_OUT="$(journalctl -u scx-lunar.service --since "${BEGIN_TS}" -o cat --no-pager || true)"
LAST_METRIC="$(printf '%s\n' "${LOG_OUT}" | grep 'scx_lunar metrics:' | tail -n 1 || true)"
if [[ -z "${LAST_METRIC}" ]]; then
    echo "ERROR: no scx_lunar v3.1 metrics observed within 12s" >&2
    printf '%s\n' "${LOG_OUT}" >&2
    rollback_and_fail
fi
if printf '%s\n' "${LAST_METRIC}" | grep -qE 'errs=[1-9][0-9]*'; then
    echo "ERROR: non-zero scheduler errors in ${LAST_METRIC}" >&2
    rollback_and_fail
fi

# Disarm rescue timer upon successful verification
systemctl stop "${RESCUE_UNIT}.timer" "${RESCUE_UNIT}.service" 2>/dev/null || true
echo "Disarmed rescue unit ${RESCUE_UNIT}"

echo "=== 5. V3.1_ACTIVE_AND_VERIFIED ==="
systemctl show scx-lunar.service -p ActiveState -p NRestarts -p MainPID -p Nice -p ExecStart --no-pager
echo "sched_ext/state=$(cat /sys/kernel/sched_ext/state)"
echo "sched_ext/root/ops=$(cat /sys/kernel/sched_ext/root/ops)"
echo "Active BPF SHA256=$(hash_file "${DST_BPF}")"
echo "${LAST_METRIC}"
echo "SUCCESS: lunar-v3.1 activated cleanly in kernel."
