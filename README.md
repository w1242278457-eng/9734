# RustDesk Server Program

[![build](https://github.com/rustdesk/rustdesk-server/actions/workflows/build.yaml/badge.svg)](https://github.com/rustdesk/rustdesk-server/actions/workflows/build.yaml)

[**Download**](https://github.com/rustdesk/rustdesk-server/releases)

[**Manual**](https://rustdesk.com/docs/en/self-host/)

[**FAQ**](https://github.com/rustdesk/rustdesk/wiki/FAQ)

[**How to migrate OSS to Pro**](https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/installscript/#convert-from-open-source)

Self-host your own RustDesk server, it is free and open source.

## How to build manually

```bash
cargo build --release
```

Three executables will be generated in target/release.

- hbbs - RustDesk ID/Rendezvous server
- hbbr - RustDesk relay server
- rustdesk-utils - RustDesk CLI utilities

You can find updated binaries on the [Releases](https://github.com/rustdesk/rustdesk-server/releases) page.

If you want extra features, [RustDesk Server Pro](https://rustdesk.com/pricing.html) might suit you better.

If you want to develop your own server, [rustdesk-server-demo](https://github.com/rustdesk/rustdesk-server-demo) might be a better and simpler start for you than this repo.

## Installation

Please follow this [doc](https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/)

## Troubleshooting Connection Issues

If you're experiencing "Connection failed" or "Relay not working" issues after self-hosting, use the following steps to diagnose and resolve common problems.

### Quick Diagnosis with `rustdesk-utils`

The `rustdesk-utils` tool provides a `doctor` command to quickly check your server configuration:

```bash
# Basic server connectivity check
rustdesk-utils doctor <your-server-ip>

# With key validation (recommended)
rustdesk-utils doctor <your-server-ip> --key <your-public-key>
```

**What it checks:**
- DNS resolution of your server address
- TCP connectivity to all critical ports
- Key format validation (if `--key` is provided)
- Summary with hints for common issues

---

### Port Reference

Ensure these ports are open in your firewall/security groups:

| Port | Protocol | Service | Purpose | Critical |
|------|----------|---------|---------|----------|
| 21115 | TCP/UDP | hbbs | NAT type test | Yes |
| 21116 | TCP/UDP | hbbs | ID registration & hole punching | **Required** |
| 21117 | TCP | hbbr | Relay server | **Required** |
| 21118 | TCP | hbbs | WebSocket (for web client) | Optional |
| 21119 | TCP | hbbr | WebSocket relay | Optional |

**Check firewall rules on both the server and any network devices in between.**

---

### Common Issues & Solutions

#### 1. "Cannot connect to ID server" / "ID not registered"

**Symptoms:**
- Client shows "Connecting..." indefinitely
- Log shows `[CONN] ... ID_NOT_EXIST` or peer never registers

**Checklist:**
- [ ] hbbs process is running: `ps aux | grep hbbs`
- [ ] Port 21116 TCP/UDP is open: `netstat -tulpn | grep 21116`
- [ ] Client has correct ID server address
- [ ] No firewall/iptables blocking port 21116

**Server log indicators to watch:**
```
[AUTH] Peer XXXXX ip/pk mismatch...   → Key or IP changed unexpectedly
[AUTH] Peer XXXXX uuid mismatch...    → Different device using same ID
```

#### 2. "Direct connection failed, trying relay" / "Relay not working"

**Symptoms:**
- Connection is slow or times out
- Log shows relay attempts but no success

**Checklist:**
- [ ] hbbr process is running: `ps aux | grep hbbr`
- [ ] Port 21117 TCP is open
- [ ] hbbs is configured with correct relay server address (`-r` flag)
- [ ] Both clients can reach the relay server

**Server log indicators:**
```
[RELAY] Connection XXXXX from YYYYY - WAITING_FOR_PEER  → One side connected, waiting for other
[RELAY] Request XXXXX from YYYYY TIMEOUT                 → Peer didn't connect within 30s
[RELAY] Connection from XXXXX rejected: KEY_MISMATCH     → Key doesn't match
```

#### 3. Key Mismatch Issues

**Symptoms:**
- Connection fails immediately after "Ready to connect"
- Log shows `LICENSE_MISMATCH` or `KEY_MISMATCH`

**Checklist:**
- [ ] Server key: Check `id_ed25519.pub` in hbbs working directory
- [ ] Client key: Verify Settings → Network → ID/Relay Server → Key
- [ ] Keys are **exactly identical** (no extra spaces, same case)
- [ ] Using public key (from `id_ed25519.pub`), not secret key

**Server log indicators:**
```
[CONN] Punch/Relay request from XXXXX failed: KEY_MISMATCH  → Client key != Server key
[RELAY] Connection from XXXXX rejected: KEY_MISMATCH         → Relay key validation failed
```

#### 4. Peer Shows as Offline

**Symptoms:**
- One client shows another as "Offline"
- Log shows `PEER_OFFLINE`

**Checklist:**
- [ ] Both clients are running and connected to the same hbbs
- [ ] No network isolation between clients and server
- [ ] Check registration timeout (default 30s)

**Server log indicators:**
```
[CONN] Punch/Relay request from XXXXX failed: PEER_OFFLINE  → Target peer not registered recently
```

---

### Log Interpretation Guide

When troubleshooting, look for these tagged log entries and map them to diagnostic categories:

| Log Tag | Meaning | Diagnostic Category | Common Error Patterns |
|---------|---------|---------------------|----------------------|
| `[AUTH]` | Authentication phase | `[KEY]` validation | `ip/pk mismatch`, `uuid mismatch` |
| `[CONN]` | Connection attempt | `[PORT]` + `[KEY]` | `KEY_MISMATCH`, `PEER_OFFLINE`, `ID_NOT_EXIST` |
| `[RELAY]` | Relay connection | `[PORT]` (hbbr) | `KEY_MISMATCH`, `TIMEOUT`, `WAITING_FOR_PEER` |
| `[PORT]` | Port check (doctor) | `[PORT]` connectivity | `CONNECTION_REFUSED`, `TIMED_OUT` |
| `[KEY]` | Key validation (doctor) | `[KEY]` format | `INVALID`, `key too short` |
| `[DNS]` | DNS resolution (doctor) | `[DNS]` lookup | `FAILED to resolve` |

#### Error Pattern Reference

| Error Pattern in Logs | Meaning | Suggested Action |
|----------------------|---------|-------------------|
| `KEY_MISMATCH` | Client key doesn't match server key | Verify key in client settings matches `id_ed25519.pub` |
| `PEER_OFFLINE` | Target peer hasn't registered recently | Ensure target client is running and connected |
| `ID_NOT_EXIST` | Target ID has never registered | Check if target ID is correct and client is online |
| `TIMEOUT` | Network operation timed out | Check firewall, network connectivity, or service status |
| `WAITING_FOR_PEER` | One side connected, other missing | Verify both clients can reach the relay server |
| `CONNECTION_REFUSED` | Port is closed or service not running | Check if hbbs/hbbr is running on the correct port |
| `TIMED_OUT` | Connection attempt timed out | Check firewall rules and network routing |
| `ip/pk mismatch` | IP or public key changed unexpectedly | Check for key regeneration or IP conflicts |
| `uuid mismatch` | Different device using same ID | Check if multiple devices share the same RustDesk ID |

---

### Step-by-Step Debug Flow

1. **Check server processes:**
   ```bash
   ps aux | grep -E 'hbbs|hbbr'
   ```

2. **Check listening ports:**
   ```bash
   netstat -tulpn | grep -E '2111[5-9]'
   ```

3. **Run the doctor tool:**
   ```bash
   rustdesk-utils doctor <server-ip> --key <your-key>
   ```

4. **Check server logs in real-time:**
   ```bash
   # For hbbs
   tail -f /var/log/hbbs.log  # or wherever your logs go
   
   # For hbbr
   tail -f /var/log/hbbr.log
   ```

5. **Look for specific error patterns:**
   - `KEY_MISMATCH` → Key doesn't match between client and server
   - `PEER_OFFLINE` → Target peer isn't registered
   - `ID_NOT_EXIST` → Target ID has never registered
   - `TIMEOUT` → Network connectivity issue
   - `WAITING_FOR_PEER` → One side connected, other missing

---

### Still Stuck?

1. Verify your client network settings:
   - ID Server: `your-server-ip:21116`
   - Relay Server: `your-server-ip:21117`
   - Key: Contents of `id_ed25519.pub`

2. Test basic connectivity from client:
   ```bash
   # Test TCP connectivity to critical ports
   telnet your-server-ip 21116
   telnet your-server-ip 21117
   ```

3. Check for NAT issues:
   - If both clients are on the same LAN, ensure they can reach each other directly
   - If behind different NATs, relay server (hbbr) must be accessible from both
