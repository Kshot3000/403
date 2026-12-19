# Native UI service status boundary

The read-only client in `common::status_client` sends only `GetStatus` over an already established transport. The exact server handler is exercised in memory in `service/tests/status_client.rs`. It does not open the Windows pipe or change the wire schema.

A native adapter still needs to authenticate the local service, apply connect and read deadlines, and discard the previous snapshot on disconnect or expiry. Do not expose raw service errors, and do not infer model or protection status from a name, Learning Mode, or alert count. The current service response contains none of those statuses. The UI's imported Tier 1 model-load receipt is a separate developer diagnostic and must not fill in a missing live status.

The server explicitly rejects remote clients, reserves the first pipe instance, caps active sessions, and gives each frame read and write a deadline. These are transport limits, not user authorization. Per-user security descriptors and service identity still need implementation and Windows validation; see [Microsoft's named pipe documentation](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew).

Next integration gate: verify the real Windows named pipe access boundary and its read-only client behavior in a packaged Windows build before wiring the native UI.
