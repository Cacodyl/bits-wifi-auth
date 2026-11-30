#!/bin/sh
# Installs the `bitswifi` command into ~/.local/bin, pointing at this folder.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$HOME/.local/bin"
mkdir -p "$BIN"
printf '#!/bin/sh\nexec python3 "%s/bits_wifi.py" "$@"\n' "$DIR" > "$BIN/bitswifi"
chmod +x "$BIN/bitswifi" "$DIR/bits_wifi.py"
echo "Installed $BIN/bitswifi"
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "Add this to ~/.zshrc:  export PATH=\"$BIN:\$PATH\"" ;;
esac
echo "Next: bitswifi setup"
