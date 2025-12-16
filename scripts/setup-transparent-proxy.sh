#!/bin/bash

# Illumio Transparent Proxy - iptables setup script
# This script configures iptables to redirect outbound HTTPS traffic to the transparent proxy

set -e

PROXY_PORT="${PROXY_PORT:-15001}"
PROXY_UID="${PROXY_UID:-}"
LOG_PREFIX="illumio-proxy"

usage() {
    cat <<EOF
Usage: $0 [enable|disable|status]

Configures iptables to redirect outbound HTTPS traffic to the Illumio transparent proxy.

Commands:
  enable   - Enable transparent proxy redirection
  disable  - Disable transparent proxy redirection
  status   - Show current iptables rules

Environment Variables:
  PROXY_PORT  - Port the transparent proxy listens on (default: 15001)
  PROXY_UID   - UID of the proxy process to exclude from redirection (optional but recommended)

Examples:
  # Enable redirection to proxy on port 15001
  sudo ./setup-transparent-proxy.sh enable

  # Enable with custom port and proxy UID
  sudo PROXY_PORT=8888 PROXY_UID=1000 ./setup-transparent-proxy.sh enable

  # Disable redirection
  sudo ./setup-transparent-proxy.sh disable

  # Check status
  sudo ./setup-transparent-proxy.sh status
EOF
}

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo "Error: This script must be run as root"
        exit 1
    fi
}

enable_redirection() {
    echo "Enabling transparent proxy redirection..."
    echo "  Proxy port: $PROXY_PORT"

    # Create a new chain for Illumio proxy
    if ! iptables -t nat -L ILLUMIO_PROXY &>/dev/null; then
        iptables -t nat -N ILLUMIO_PROXY
        echo "  Created ILLUMIO_PROXY chain"
    fi

    # Exclude proxy process itself from redirection (prevents infinite loop)
    if [ -n "$PROXY_UID" ]; then
        iptables -t nat -A ILLUMIO_PROXY -m owner --uid-owner "$PROXY_UID" -j RETURN
        echo "  Excluded proxy process (UID: $PROXY_UID)"
    fi

    # Exclude localhost traffic
    iptables -t nat -A ILLUMIO_PROXY -d 127.0.0.0/8 -j RETURN
    echo "  Excluded localhost traffic"

    # Exclude private networks (optional - comment out if you want to intercept internal traffic)
    # iptables -t nat -A ILLUMIO_PROXY -d 10.0.0.0/8 -j RETURN
    # iptables -t nat -A ILLUMIO_PROXY -d 172.16.0.0/12 -j RETURN
    # iptables -t nat -A ILLUMIO_PROXY -d 192.168.0.0/16 -j RETURN

    # Redirect HTTPS traffic (port 443) to proxy
    iptables -t nat -A ILLUMIO_PROXY -p tcp --dport 443 -j REDIRECT --to-ports "$PROXY_PORT"
    echo "  Added redirection rule: HTTPS (443) -> $PROXY_PORT"

    # Hook into OUTPUT chain
    if ! iptables -t nat -C OUTPUT -p tcp --dport 443 -j ILLUMIO_PROXY &>/dev/null; then
        iptables -t nat -A OUTPUT -p tcp --dport 443 -j ILLUMIO_PROXY
        echo "  Hooked into OUTPUT chain"
    fi

    echo "Transparent proxy redirection enabled successfully!"
    echo ""
    echo "IMPORTANT: Make sure the Illumio proxy is running on port $PROXY_PORT"
    echo ""
}

disable_redirection() {
    echo "Disabling transparent proxy redirection..."

    # Remove from OUTPUT chain
    if iptables -t nat -C OUTPUT -p tcp --dport 443 -j ILLUMIO_PROXY &>/dev/null; then
        iptables -t nat -D OUTPUT -p tcp --dport 443 -j ILLUMIO_PROXY
        echo "  Removed from OUTPUT chain"
    fi

    # Flush and delete ILLUMIO_PROXY chain
    if iptables -t nat -L ILLUMIO_PROXY &>/dev/null; then
        iptables -t nat -F ILLUMIO_PROXY
        iptables -t nat -X ILLUMIO_PROXY
        echo "  Deleted ILLUMIO_PROXY chain"
    fi

    echo "Transparent proxy redirection disabled successfully!"
}

show_status() {
    echo "=== Illumio Transparent Proxy Status ==="
    echo ""

    if iptables -t nat -L ILLUMIO_PROXY &>/dev/null; then
        echo "Status: ENABLED"
        echo ""
        echo "ILLUMIO_PROXY chain rules:"
        iptables -t nat -L ILLUMIO_PROXY -n -v --line-numbers
        echo ""
        echo "OUTPUT chain hooks:"
        iptables -t nat -L OUTPUT -n -v --line-numbers | grep ILLUMIO_PROXY || echo "  (none)"
    else
        echo "Status: DISABLED"
        echo ""
        echo "ILLUMIO_PROXY chain does not exist"
    fi
}

# Main
case "${1:-}" in
    enable)
        check_root
        enable_redirection
        ;;
    disable)
        check_root
        disable_redirection
        ;;
    status)
        check_root
        show_status
        ;;
    -h|--help|help)
        usage
        ;;
    *)
        echo "Error: Invalid command"
        echo ""
        usage
        exit 1
        ;;
esac
