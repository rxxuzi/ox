# ox

Minimal secure chat. 2100 lines of C, 3-byte frame header, E2EE by default.

No HTTP. No JSON. No history. No metadata. You own the server, you own the conversation.

## What is ox

ox is a minimal encrypted chat system built in C. It runs over TLS 1.3 with a 3-byte binary framing protocol instead of HTTP. Direct messages are end-to-end encrypted with X25519 key exchange and AES-256-GCM — the server cannot read them even if compromised.

ox is designed for people who want to own their communication infrastructure. You run the server, you control the data. Nothing is logged, nothing is stored.

## Features

- Custom binary protocol (3-byte header, no HTTP overhead)
- TLS 1.3 mandatory (ECDHE forward secrecy)
- E2EE direct messages (X25519 + AES-256-GCM)
- Channels (#general, #dev, ...)
- ncurses TUI with command hints and tab completion
- Heartbeat with automatic reconnection
- Brute-force protection (per-peer cooldown + global lockout)

## Build

```
sudo apt install libssl-dev libncurses-dev
make
```

## Quick start

```bash
# generate self-signed certificate
./ox cert

# start server
./ox serve mysecret

# connect (TUI mode, default)
./ox c alice mysecret

# connect (plain mode)
./ox c alice mysecret -q

# connect to remote server
./ox c alice mysecret chat.example.com 4443 server.crt
```

## Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `/msg <user> <text>` | `/m` | Send E2EE direct message |
| `/join <#channel>` | `/j` | Switch channel |
| `/channels` | `/ch` | List all channels |
| `/list` | `/l` | Users in current channel |
| `/?` | | Show help |
| `/quit` | `/q` | Disconnect |

All DMs are end-to-end encrypted. There is no unencrypted DM option.

## CLI

```
ox serve   <password> [cert key port]
ox connect <name> <password> [host port ca] [-q]
ox cert
ox -v | --version
ox -h | --help
```

## Architecture

See [PROTOCOL.md](PROTOCOL.md) for the full protocol specification.

```
Client                       Server                      Client
  |----TLS 1.3 handshake----->|                            |
  |----HELLO("ox/1")--------->|                            |
  |<---HELLO("ox/1")----------|                            |
  |----AUTH(password)--------->|                            |
  |<---AUTH_OK----------------|                            |
  |----JOIN("alice")--------->|                            |
  |<---CHAN("#general")-------|                            |
  |                           |<---JOIN("bob")------------|
  |                           |<---PUBKEY(bob_pub)--------|
  |<---PUBKEY(bob_pub)--------|                            |
  |                           |                            |
  |  /msg bob hello           |                            |
  |  X25519(priv, bob_pub)    |                            |
  |  AES-256-GCM seal         |                            |
  |----EDM(bob, ciphertext)-->|----EDM(alice, ciphertext)->|
  |                           |     AES-256-GCM open       |
  |                           |     → "hello"              |
```

The server relays encrypted blobs. It never sees plaintext DMs.

## Design philosophy

**Privacy by default.** Encryption is not optional. DMs are always E2EE. The server stores nothing.

**Server you own.** No federation, no cloud, no third party. You run it, you control it.

**Small enough to audit.** ~2100 lines of C. One person can read and understand all of it in an afternoon.

**C for transparency.** No hidden runtime, no garbage collector, no abstraction layers. What you write is what the CPU executes.

**Minimal wire format.** 3-byte frame header. No HTTP headers, no JSON, no XML.

## Security

- TLS 1.3 with ECDHE forward secrecy
- E2EE: X25519 Diffie-Hellman + HKDF-SHA256 + AES-256-GCM
- GCM authentication tags detect tampering
- Keys are cleansed from memory after use (OPENSSL_cleanse)
- Per-peer auth cooldown + global lockout after 3 failures
- No message history on server
- No HTTP metadata (User-Agent, cookies, referrer, etc.)

## Dependencies

- OpenSSL 3.x (libssl, libcrypto)
- ncurses (libncurses)
- C11 compiler (gcc, clang)

## License

MIT