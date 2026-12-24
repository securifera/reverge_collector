# reverge-proxify

`reverge-proxify` is the job-scoped HTTP interception proxy used by the Reverge
collector. It is based on ProjectDiscovery Proxify v0.0.16 and emits bounded
Reverge HTTP observations instead of raw proxy history.

The JSONL output contains method, URL, status, direct peer IPv4 address, content
length, and WappalyzerGo technology matches. Request and response headers and bodies are
used only inside the process for fingerprinting and are never written to the
observation file. URL user information, query strings, and fragments are also
removed before output.

Response bytes are sampled while the client reads them, so capture does not
delay streaming responses. At most 256 KiB per textual response is retained in
memory for fingerprinting. Duplicate response identities are skipped, and no
more than 256 observations are emitted for one process.

## Build

```sh
CGO_ENABLED=0 go build -buildvcs=false -trimpath -mod=readonly -o reverge-proxify .
```

## Run

```sh
reverge-proxify \
  -http-addr 127.0.0.1:18888 \
  -config-directory /etc/reverge-proxify \
  -observations /tmp/http-observations.jsonl \
  -ready-file /tmp/reverge-proxify.ready
```

The ready file is written atomically after the listener accepts a loopback TCP
connection. Sending `SIGTERM` or `SIGINT` writes a final summary record and
closes the observation file.

```json
{"type":"ready","version":"v0.1.0","http_addr":"127.0.0.1:18888","pid":1234}
{"type":"summary","version":1,"captured":4,"dropped":0,"deduplicated":2,"truncated":false,"reason":"terminated"}
```

Generate or export the interception CA with the same configuration directory.

```sh
reverge-proxify \
  -config-directory /etc/reverge-proxify \
  -out-ca /usr/local/share/ca-certificates/reverge-proxify.crt
```

The caller must trust that CA before sending HTTPS clients through the proxy.
The proxy only accepts a numeric loopback listener address and a nonzero port.
