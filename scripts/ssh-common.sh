# Shared options for loopback-only lab connections.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${SOCLAB_VM_USER:?Set SOCLAB_VM_USER to your lab VM SSH user}"
port="${SOCLAB_VM_SSH_PORT:-22222}"
[[ "$SOCLAB_VM_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "Invalid SSH user" >&2; exit 1; }
[[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || { echo "Invalid SSH port" >&2; exit 1; }
[[ -f "$root/vm/run/id_ed25519" && -f "$root/vm/run/known_hosts" ]] || { echo "Missing private VM SSH files" >&2; exit 1; }
SSH_OPTIONS=(-i "$root/vm/run/id_ed25519" -p "$port" -o BatchMode=yes
  -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$root/vm/run/known_hosts"
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=30)
VM_DEST="$SOCLAB_VM_USER@127.0.0.1"
