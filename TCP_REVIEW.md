# TCP router correctness and hardening backlog

Open correctness issues and hardening work for the TCP `sni-router` binary in
[src/main.rs](src/main.rs), including frontend TLS, backend TLS, and Unix socket
handoff.

## Confirmed issues

### High: post-handshake TLS control messages are not handled

Frontend TLS returns a raw `TcpStream` after installing kTLS keys. Backend TLS
calls `KtlsStream::into_raw()` and also returns a raw stream. The proxy copy
loops therefore have no TLS control-message handler. For FD handoff, the
receiving process does not receive the userspace TLS state needed for updates.

Reproduction: complete a TLS 1.3 frontend handshake, send KeyUpdate followed by
application data, and read through the raw kTLS socket. The read fails with
`EIO`. After the control message is consumed, further reads can encounter
`EKEYEXPIRED` until new receive keys are installed; see the
[kernel TLS documentation](https://kernel.org/doc/html/latest/networking/tls.html).

Fix direction: retain ownership of post-handshake TLS state and process control
records, including key updates and alerts. Keep a TLS-aware stream on backend
connections instead of immediately discarding its wrapper. The current ktls
6.0.2 wrapper does not itself implement KeyUpdate handling, so preserving that
wrapper alone is insufficient. Test both proxy directions and define how FD
handoff recipients can support the required TLS control state.

### High: TCP connection tasks lack an admission limit

`mainloop` spawns a task for every accepted connection. Both configured
timeouts are optional, so slow clients can keep arbitrarily many tasks alive.

Fix direction: limit concurrent tasks across TCP accepts and received FD
handoffs. Cover slow clients and capacity recovery in regression tests.

## Manually added

### No idle connection timeout

There's a full connection timeout, but no idle timeout.

### Cut off TLS connections look like they ended fine

If we don't get a TLS close then that should be a failure for the application.
Oh well.

This goes for TLS in multiple places here.

### We pre-allocate room for ClientHello

`ensure_bytes_available` preallocates up to 64KiB from just 5 bytes. But then
again it's not hard to send the 64KiB, too, so is it really that bad?
