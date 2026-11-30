# BITS Wi-Fi auto-login (macOS)

## One-time setup
```sh
git clone <this repo> && cd bits-wifi-auth
./install.sh          # creates the `bitswifi` command in ~/.local/bin
bitswifi setup        # asks username, password (hidden), student/staff
```
Saves `config.ini` next to the script, readable only by you (git-ignored).
Needs only macOS + Python 3, no extra packages.

## Daily use
```sh
bitswifi
```
Joins BITS Wi-Fi if needed, logs in, then keeps you logged in **in the background**.
You can close the terminal. It stops by itself when you switch to another network
or turn Wi-Fi off.

| command | |
|---|---|
| `bitswifi` | connect + login + keep alive in background |
| `bitswifi status` | on BITS? online? auto-login running? |
| `bitswifi log` | watch what it's doing (Ctrl-C to exit the view) |
| `bitswifi stop` | stop auto-login |
| `bitswifi setup` | change username / password / network |
| `--network staff` | override the network for this run |
| `--no-wifi` | only handle the login page, never switch networks |

## How it works
- Every 20 s it loads `http://captive.apple.com/hotspot-detect.html`. When the session
  has expired, the firewall intercepts that request and redirects to the login page, so
  the tool finds the page, fills it, and submits it. No disconnect/reconnect dance.
- After login it pings the portal's keepalive URL so the session doesn't lapse to begin with.
- macOS hides the Wi-Fi name, so "am I on BITS?" is decided from the DHCP domain the
  campus hands out (`bits-pilani.ac.in`).
- Wrong password → it pauses 10 minutes between attempts so your account doesn't get locked.
- Closing the lid is fine: after wake it waits for macOS to reconnect, then re-logs in if needed.
