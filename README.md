# rust-nethernet

`rust-nethernet` is an asynchronous Rust library and terminal application for
Minecraft Bedrock's WebRTC-based `NetherNet` transport, Microsoft/Xbox
authentication, and the Bedrock Realms REST API.

The default compatibility profile targets stable Bedrock **26.44**:

| Setting | Value |
| --- | --- |
| Client version | `1.26.44` |
| Bedrock network protocol | `2168` |
| Realms `Client-Version` | `1.26.44` |

This project is unofficial and is not affiliated with Mojang or Microsoft.

## What is implemented

- Tokio-native, `Send + Sync` client, listener, and session APIs.
- WebRTC offer/answer negotiation, trickle ICE, DTLS/SCTP, and Minecraft's
  `ReliableDataChannel` / `UnreliableDataChannel` pair.
- The real Bedrock countdown framing format: one remaining-fragment byte and
  payload slices of up to 10,000 bytes. An explicitly separate extended
  16-bit flagged framing API is also available for private protocols.
- Legacy Xbox envelopes and current Minecraft-services JSON-RPC WebSocket
  signaling, TURN discovery, delivery acknowledgements, heartbeat, candidate
  ordering, bounded queues, cancellation, connection events, and ICE RTT.
- Microsoft consumer device-code OAuth with refresh-token and local cache
  reuse, followed by Xbox User Token and Realms XSTS exchanges.
- Prismarine Auth 3.1.1 as the terminal UI's default login provider, including
  Bedrock services `MCToken` acquisition and isolated JSON IPC with redacted
  diagnostics.
- Bedrock Realms invite resolution, invite acceptance, join metadata, bounded
  HTTP bodies, and retry handling for transient service errors.
- A Ratatui application with login, Realm join, and session-monitor views.

There are no `unsafe` blocks in this crate. Network input, fragment counts,
message sizes, signaling frames, and HTTP bodies are bounded.

## Important Realms and `NetherNet` distinction

Mojang's standard Bedrock Realms join endpoint returns a direct `RakNet` address,
for example `realm.example:19132`. It does **not** normally return a `NetherNet`
peer ID or signaling token. These are separate transports.

`RealmsClient::resolve_and_join` therefore always exposes the genuine direct
address. `RealmsClient::connect_nethernet` is only usable when a private or
partner-compatible service includes the optional `netherNet` signaling
extension. It returns a clear error when Mojang returns only `RakNet` data; it
never invents credentials or sends custom bytes to a Realm server.

## Requirements

- Rust 1.88 or newer.
- Node.js 18 or newer and npm when running the terminal UI. The Rust library
  itself does not require Node.js.
- An Xbox profile on the Microsoft account and access to the target Realm.

The UI uses Prismarine Auth's `live` device-code flow with its published
`MinecraftNintendoSwitch` title configuration. This avoids requiring every UI
user to register an Entra application, but it relies on an existing Minecraft
title identity and can be affected by upstream authentication changes. The
dependency is pinned exactly in `package-lock.json`.

Prismarine's UI token files are written beneath `.prismarine-auth/`. The native
Rust OAuth implementation remains available through `PrismarineAuth`; it uses
`.auth_cache.json` by default and requires a registered Microsoft public-client
application ID. Both cache locations are excluded by `.gitignore`.

## Build and test

```bash
npm ci
npm run check:auth-helper
npm test
cargo check --all-targets
cargo test
cargo clippy --all-targets -- -D warnings
```

The suite includes a real in-process two-peer WebRTC negotiation, mocked
Microsoft/Xbox/Realms HTTP exchanges, framing edge cases, SDP and ICE parsing,
and TUI state tests. It does not contact production services during tests.

## Terminal application

Install the pinned Prismarine Auth dependency and run the UI:

```bash
npm install
cargo run --bin rust-nethernet-ui
```

No personal OAuth client ID is required for the UI. Set
`RUST_NETHERNET_NODE` only when the Node executable is not named `node`, or
`RUST_NETHERNET_PRISMARINE_DIR` when dependencies are installed somewhere
other than the repository or one of the executable's parent directories.

UI controls:

- Login view: press Enter and follow the displayed Microsoft URL and device
  code. Cached sessions normally skip the prompt on later runs.
- Realm view: enter a raw invite code or `https://realms.gg/...` link and press
  Enter. Accepting a new invite adds the Realm to the account.
- Monitor view: inspect the direct address, connection/channel state, ICE
  candidates, RTT, packet counters, and bounded connection log.
- Press Esc to go back, `q` on the monitor, or Ctrl-C anywhere to exit.

## Library usage

### Authenticate and join a Realm

This library example uses the standalone native Rust authenticator. Unlike the
UI's Prismarine helper, it requires your own Microsoft public-client
application ID with device-code flow enabled.

```no_run
use std::sync::Arc;

use rust_nethernet::{
    AuthConfig, AuthFlow, NetherNetConfig, PrismarineAuth, RealmsClient, Result,
};

#[tokio::main]
async fn main() -> Result<()> {
    let config = NetherNetConfig::default();
    let auth = Arc::new(PrismarineAuth::new(AuthConfig::new(
        "your-public-client-id",
        &config.auth_cache_path,
    ))?);

    // Subscribe before authentication if the application needs to render the
    // device URL and user code.
    let mut prompts = auth.subscribe_device_codes();
    let prompt_task = tokio::spawn(async move {
        if let Ok(prompt) = prompts.recv().await {
            println!("Open {} and enter {}", prompt.verification_uri, prompt.user_code);
        }
    });
    let authorization = auth.authenticate().await?;
    prompt_task.abort();
    println!("Authenticated Xbox user hash: {}", authorization.user_hash());

    let realms = RealmsClient::new(&config, auth)?;
    let connection = realms.resolve_and_join("YOUR-INVITE-CODE").await?;
    println!("Realm: {}", connection.world.name);
    println!("Direct Bedrock address: {}", connection.join.server_address()?);
    Ok(())
}
```

`resolve_invite` is read-only. `resolve_and_join` accepts invite membership when
the account is not already a member, then calls `/worlds/{id}/join`.

### Use a custom signaling channel

Implement the object-safe `SignalingChannel` trait for a relay, Xbox session, or
test harness, then hand the connected channel to the client:

```ignore
let signaling: Arc<dyn SignalingChannel> = Arc::new(my_signaling_channel);
let client = NetherNetClient::new(NetherNetConfig::default())?;
let session = client.connect(signaling).await?;

session.send(packet).await?;              // ordered and reliable
session.send_unreliable(movement).await?; // one-frame, no retransmits
let packet = session.receive().await?;
```

Large unreliable packets are rejected because loss of one countdown fragment
would make reassembly ambiguous. Reliable packets are fragmented and reassembled
automatically.

For the current services WebSocket, call `NetherNetClient::connect_json_rpc`
with the local `NetherNet` ID, remote player/network ID, and a caller-obtained
Bedrock services `MCToken`. The Realms XSTS credential is intentionally not
treated as an `MCToken`; they have different relying parties and cannot be
substituted safely.

## Configuration

`NetherNetConfig` controls:

- ICE servers and local UDP bind addresses;
- connect, signaling, idle, and ping intervals;
- the 10,000-byte SCTP payload limit and maximum reassembled message size;
- signaling and Realms endpoints;
- auth cache location; and
- the Bedrock compatibility profile.

Override `BedrockCompatibility` explicitly when targeting a later client. A
displayed release number alone is not enough: confirm both the Bedrock packet
protocol and Realms client header before changing it.

## Observability and secret handling

Core connection, signaling, and HTTP operations are instrumented with `tracing`.
Applications choose their own subscriber. Access tokens, refresh tokens, XSTS
tokens, signaling authorization, and invite codes are never written to tracing
fields. Token-bearing `Debug` implementations redact their secrets.

Treat the auth cache as a password-equivalent secret. The crate requests mode
`0600` when creating it on Unix. Never commit it, paste it into an issue, or use
production credentials with an untrusted signaling endpoint.

## Project layout

```text
src/
├── auth/        Microsoft device code, Xbox User Token, XSTS, cache
├── realms/      invite normalization, schemas, Realms REST client
├── signaling/   typed signals, SDP/ICE, legacy and JSON-RPC relays
├── transport/   webrtc-rs lifecycle and packet framing
├── client.rs    outbound session factory
├── listener.rs  one-peer inbound acceptance
└── session.rs   packet API and telemetry
apps/ui/         interactive Ratatui application
```

## License

Licensed under either the MIT License or Apache License 2.0, at your option.
