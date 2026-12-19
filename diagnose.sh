#!/bin/bash
PORT="${WADM_PORT:-8168}"

echo "=== WADM Diagnostic Tool ==="
echo "1. Checking if wadm service/process is running..."
if command -v systemctl > /dev/null 2>&1 && systemctl is-active --quiet wadm; then
    echo "WADM systemd service is ACTIVE."
elif pgrep -x "wadm" > /dev/null 2>&1; then
    echo "WADM process is RUNNING (PID: $(pgrep -x wadm | tr '\n' ' '))."
else
    echo "WADM is NOT RUNNING."
    echo "   Inspect service status with: sudo systemctl status wadm"
    echo "   Inspect recent logs with:    journalctl -u wadm -n 50 --no-pager"
    exit 1
fi

echo "--------------------------------"
echo "2. Checking port ${PORT}..."
if (ss -tulpn 2>/dev/null || sudo -n ss -tulpn 2>/dev/null) | grep -qE ":${PORT}([[:space:]]|$)"; then
    echo "Port ${PORT} is OPEN and listening."
else
    echo "Port ${PORT} is NOT listening. Application might be starting up or failed to bind."
    echo "   Check logs with: journalctl -u wadm -n 50 --no-pager"
    exit 1
fi

echo "--------------------------------"
echo "3. Testing Local Health Endpoint (/api/health)..."
if curl -fsS "http://127.0.0.1:${PORT}/api/health" > /dev/null 2>&1; then
    echo "Local HTTP health check SUCCESSFUL (http://127.0.0.1:${PORT}/api/health)."
elif curl -fsSk "https://127.0.0.1:${PORT}/api/health" > /dev/null 2>&1; then
    echo "Local HTTPS health check SUCCESSFUL (https://127.0.0.1:${PORT}/api/health)."
else
    echo "Local health check FAILED on both HTTP and HTTPS for port ${PORT}."
    echo "   Inspect service status with: sudo systemctl status wadm"
    echo "   Inspect recent logs with:    journalctl -u wadm -n 50 --no-pager"
    echo "   If local works but remote fails, it is a FIREWALL issue."
fi

echo "--------------------------------"
echo "4. Checking Firewall (UFW)..."
if command -v ufw > /dev/null 2>&1; then
    sudo ufw status | grep "${PORT}" || echo "No UFW rule matching port ${PORT}."
else
    echo "UFW not installed/found. Check protection manually (nftables/iptables/Security Groups)."
fi
