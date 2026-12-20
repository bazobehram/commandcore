# CommandCore iOS / iPadOS Agent (Preview)

Pure-Swift implementation of **CommandCore Agent Protocol v1** (`CryptoKit` Ed25519 + app-sandboxed filesystem + device telemetry + SwiftUI enrollment view) for iPhone and iPad.

## Supported capabilities

| Capability | Status | Notes |
| --- | --- | --- |
| `system.info`, `system.metrics` | Supported | OS version, CPU count, physical memory, disk usage, battery percentage |
| `fs.list`, `fs.read`, `fs.stat`, `fs.write`, `fs.delete` | Supported (sandboxed) | Strictly confined to the app's sandbox container; path traversal blocked |
| `shell.exec`, `docker.*`, `services.*`, `desktop.*` | Not supported | Disallowed by iOS platform sandbox; `local_max_permission_profile` capped at `STANDARD` or `READ_ONLY` |

## Testing locally (macOS with Swift 5.9+)

```bash
cd agent/ios
swift test
```

## Notes on App Store / TestFlight distribution

iOS restricts persistent background WebSocket execution; the companion agent connects while active in the foreground and automatically reconnects when resumed. TestFlight / App Store builds require an Apple Developer Program signing certificate.
