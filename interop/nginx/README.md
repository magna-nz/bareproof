# nginx in front of our own servers

Runs the test wallet against our issuer and a site behind a real nginx, over HTTPS. It checks four things:

- With nginx's default settings, collecting credentials fails. The docs say so, and this keeps them true.
- With [bareproof-headers.conf](bareproof-headers.conf), the setting the docs recommend, collecting works, up to the largest batch.
- A site needs no setting. The proofs go through nginx with its defaults.
- With [no-temporary-files.conf](no-temporary-files.conf), nginx writes no request or reply to its disk. Without it, it does.

Each check runs over HTTP/1.1 and HTTP/2.

## Run it

Needs Docker and the .NET 10 SDK. From the repository's main folder:

```bash
dotnet run --project interop/dotnet -- nginx interop/nginx
```

It takes a few seconds. The code is in [interop/dotnet/NginxRun.cs](../dotnet/NginxRun.cs), because it shares its servers with the Multipaz test. It uses the image `nginx:stable-alpine`, or the one named after the folder. The TLS key is made for each run and deleted afterwards.

| File | Holds |
|---|---|
| `servers.conf` | The two servers, with only the usual proxy settings |
| `bareproof-headers.conf` | The recommended setting |
| `no-temporary-files.conf` | Two optional settings, for privacy |

## What happens with the default settings

The `DPoP` header holds an ML-DSA-65 key and signature. For the issuer `https://id.example` it is 8,129 bytes on `/token` and 8,205 on `/credential`. nginx allows 8 KB (8,192 bytes) for one header field, so the first request passes and the second does not. Seen on nginx 1.30.9:

| | The wallet gets | nginx logs |
|---|---|---|
| HTTP/1.1 | 400, with nginx's own page | `client sent too long header line: "DPoP: ...` |
| HTTP/2 | No status. nginx closes the connection with `ENHANCE_YOUR_CALM` | `client sent too large header field while processing HTTP/2 connection` |

- **The default log does not show the reason.** nginx writes these lines at the `info` level, and its image logs from `notice`. The test turns `info` on.
- **Some HTTP/2 clients pass.** nginx measures the header as it was sent. A client that compresses it with Huffman coding gets under the limit, as `curl` does. .NET's client does not compress it.

## Other limits

- **Where the setting goes.** Use the `http` block. nginx's documentation says that a value in a `server` block may be ignored in favour of the default server's. This was seen over plain HTTP/1.1, when the `DPoP` header came before `Host`.
- **Size of a request.** nginx allows 1 MB. The largest batch, 100 credentials, is about 820 KB, so it passes.
- **Size of a reply.** nginx's defaults passed on the reply for 100 credentials, about 1.5 MB.
- **Temporary files.** By default nginx writes a request over 16 KB to a temporary file while it passes it on. It does the same with part of a large reply if the wallet reads slowly, so the test wallet waits before reading. `client_body_buffer_size 1m` stops the first and `proxy_max_temp_file_size 0` the second. The test looks for nginx's log lines about temporary files, not at the disk itself.
- **Not tested:** HTTP/3, and any other proxy or load balancer.
