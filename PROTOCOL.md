# ox/1 Protocol Specification

Version: ox/1
Date: 2026-04-15
Status: Stable

## 1. Overview

ox/1 is a binary messaging protocol designed for secure real-time text communication. It operates over TLS 1.3 connections and provides end-to-end encryption for direct messages.

ox/1 prioritizes simplicity and auditability over extensibility. The entire protocol can be described in this single document.

## 2. Transport

All ox/1 communication occurs over TLS 1.3. The minimum TLS version is 1.3; earlier versions MUST be rejected. The default port is TCP 4443.

The TLS layer provides transport encryption, server authentication, and forward secrecy (ECDHE). ox/1 adds an application-layer E2EE on top of TLS for direct messages.

## 3. Frame Format

Every message is a single frame:

```
 0                   1                   2
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Payload Length        |     Type      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                               |
|              Payload (0..4095)                |
|                                               |
+-----------------------------------------------+
```

**Payload Length** (2 bytes, big-endian): Number of payload bytes following the type field. Range: 0 to 4095.

**Type** (1 byte): Message type identifier. See section 5.

**Payload** (variable): UTF-8 text or binary data depending on the message type.

Total header overhead: 3 bytes per message.

## 4. Connection Flow

```
Client                              Server
  |                                    |
  |--------- TLS Handshake ---------->|
  |                                    |
  |--- HELLO ("ox/1") --------------->|
  |<-- HELLO ("ox/1") ----------------|   version negotiation
  |                                    |
  |--- AUTH (password) -------------->|
  |<-- AUTH_OK -----------------------|   authentication
  |                                    |
  |--- JOIN ("alice") --------------->|
  |<-- CHAN ("#general") -------------|   session established
  |                                    |
  |<-- PUBKEY (peer keys) -----------|   key distribution
  |--- PUBKEY (own key) ------------>|
  |                                    |
  |         ... chat ...               |
  |                                    |
  |<-- PING (timestamp) -------------|   every 15 seconds
  |--- PONG (timestamp) ------------>|
  |                                    |
  |--- LEAVE ----------------------->|
  |          connection closed         |
```

### 4.1 Version Negotiation

The client sends HELLO with the protocol version string. The server responds with HELLO if the version is supported, or ERR if not. If the versions do not match, the server closes the connection.

### 4.2 Authentication

The client sends AUTH with the server password in plaintext (protected by TLS). The server computes SHA-256 of the password and compares it against the stored hash.

Rate limiting: each peer has a 1-second cooldown between authentication attempts. After 3 global failures, the server enters a 60-second lockout period.

### 4.3 Session Establishment

After authentication, the client sends JOIN with the desired username. The server checks for name collisions, assigns the user to #general, and broadcasts a join notification to the channel.

### 4.4 Heartbeat

The server sends PING every 15 seconds with an 8-byte Unix timestamp (big-endian). The client responds with PONG containing the same timestamp. If no PONG is received within 45 seconds, the server drops the connection.

## 5. Message Types

### 5.1 Handshake

| Type | Value | Direction | Payload |
|------|-------|-----------|---------|
| HELLO | 0x00 | Both | Version string ("ox/1") |
| AUTH | 0x01 | C -> S | Password (plaintext over TLS) |
| AUTH_OK | 0x02 | S -> C | Empty |
| AUTH_FAIL | 0x03 | S -> C | Error reason (UTF-8) |

### 5.2 Keepalive

| Type | Value | Direction | Payload |
|------|-------|-----------|---------|
| PING | 0x04 | S -> C | Unix timestamp (8 bytes, big-endian) |
| PONG | 0x05 | C -> S | Unix timestamp (8 bytes, big-endian) |

### 5.3 Chat

| Type | Value | Direction | Payload |
|------|-------|-----------|---------|
| JOIN | 0x10 | C -> S | Username (UTF-8, max 31 bytes) |
| MSG | 0x11 | Both | UTF-8 text (broadcast to channel) |
| LIST | 0x12 | Both | C->S: empty. S->C: newline-separated usernames |
| LEAVE | 0x13 | C -> S | Empty |
| DM | 0x14 | Both | C->S: target\0text. S->C: formatted text |

### 5.4 End-to-End Encryption

| Type | Value | Direction | Payload |
|------|-------|-----------|---------|
| PUBKEY | 0x20 | Both | C->S: 32-byte X25519 public key. S->C: name\0 + 32-byte key |
| EDM | 0x21 | Both | C->S: target\0 + encrypted blob. S->C: sender\0 + encrypted blob |

### 5.5 Channels

| Type | Value | Direction | Payload |
|------|-------|-----------|---------|
| CHAN | 0x30 | Both | C->S: channel name (switch) or empty (list). S->C: channel name (confirm) or newline-separated list |

### 5.6 Error

| Type | Value | Direction | Payload |
|------|-------|-----------|---------|
| ERR | 0xFF | S -> C | Error message (UTF-8) |

## 6. Channels

Each user is in exactly one channel at a time. The default channel is #general.

Channel names MUST start with '#' and be at most 31 bytes. Channels are created implicitly when the first user joins.

MSG broadcasts are scoped to the sender's channel. DM, EDM, and PUBKEY messages are global and not affected by channel membership. LIST returns only users in the same channel as the requester.

Sending CHAN with an empty payload requests a channel list. The server responds with all active channels and their user counts.

## 7. End-to-End Encryption

### 7.1 Key Exchange

When a client joins, it generates an ephemeral X25519 key pair and sends the public key via PUBKEY. The server broadcasts this key to all other connected clients and sends all existing public keys back to the new client.

Keys are ephemeral per session. Reconnecting generates a new key pair.

### 7.2 Shared Secret Derivation

To communicate with a peer, the client computes:

```
shared = X25519(own_private_key, peer_public_key)
symmetric_key = HKDF-SHA256(
    IKM   = shared,
    salt  = "ox",
    info  = "ox/1 e2ee",
    L     = 32
)
```

Both sides derive the same symmetric key because X25519 Diffie-Hellman is commutative.

### 7.3 Message Encryption

Messages are encrypted with AES-256-GCM:

```
encrypted_blob = nonce(12) || ciphertext || tag(16)
```

- **Nonce**: 12 bytes, randomly generated per message
- **Ciphertext**: Same length as plaintext
- **Tag**: 16-byte GCM authentication tag

Total overhead per encrypted message: 28 bytes.

### 7.4 Wire Format for EDM

```
C -> S:  target_name \0 nonce(12) ciphertext tag(16)
S -> C:  sender_name \0 nonce(12) ciphertext tag(16)
```

The server replaces the target name with the sender name and forwards the encrypted blob without modification. The server cannot decrypt the message.

### 7.5 Security Properties

- **Confidentiality**: AES-256-GCM encryption. Server sees only ciphertext.
- **Integrity**: GCM tag detects any modification.
- **Forward secrecy**: Ephemeral X25519 keys per session. Compromising a future session does not reveal past messages.
- **Key erasure**: Symmetric keys are zeroed after each encrypt/decrypt operation.

## 8. Limits

| Parameter | Value |
|-----------|-------|
| Max payload | 4095 bytes |
| Max username | 31 bytes |
| Max channel name | 31 bytes |
| Max concurrent users | 64 |
| Ping interval | 15 seconds |
| Ping timeout | 45 seconds |
| Auth cooldown | 1 second per peer |
| Auth max failures | 3 (then 60s lockout) |
| Frame header | 3 bytes |
| E2EE overhead | 28 bytes per message |
| Default port | 4443/tcp |

## 9. Comparison with HTTP-based Chat

| Property | HTTP/WebSocket | ox/1 |
|----------|---------------|------|
| Header overhead | 200-800 bytes | 3 bytes |
| Connection setup | TCP + TLS + HTTP upgrade | TCP + TLS |
| Message format | JSON/text | Binary |
| Server-side state | Sessions, tokens, cookies | Peer struct only |
| E2EE | Application layer (Signal, etc.) | Built into protocol |
| Metadata | User-Agent, cookies, referrer | None |
| Message history | Typically stored | Never stored |
| Statefulness | Stateless (HTTP) or upgrade (WS) | Persistent connection |

## 10. Implementation Notes

The reference implementation is written in C11 and uses OpenSSL for TLS and cryptographic primitives. The server uses poll(2) for I/O multiplexing with a function pointer dispatch table indexed by [state][message_type] for O(1) message routing.

The UI layer is abstracted behind a function pointer table (struct ox_ui), allowing the same client code to drive either a ncurses TUI or a plain stdio interface.

File descriptor to peer slot lookup uses a direct-indexed array (fd_map[fd] = slot) for O(1) access.