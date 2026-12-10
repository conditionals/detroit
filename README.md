# chromefp

A small HTTPS client whose transport impersonates **Windows Chrome 158**
closely enough to match the browser's fingerprints on
<https://tls.peet.ws> — TLS ClientHello (JA4 / JA3 / peetprint), HTTP/2
frame sequence (Akamai fingerprint), and request header order and values.

No anti-bot or TLS-impersonation libraries (uTLS, tls-client,
curl-impersonate) are used: the TLS 1.3 handshake, record layer, HTTP/2
framing, and HPACK are implemented in this package on top of the standard
library. The only third-party import is `golang.org/x/crypto` for
ChaCha20-Poly1305 (vetted crypto, not a fingerprinting library).

## Usage

    go build -o chromefp .
    ./chromefp https://tls.peet.ws/api/all        # prints the response body
    ./chromefp -i -v https://example.com/         # headers + handshake details

## What it replicates

The persona was derived from two ground-truth captures:

- `attachments/navigation.pcap` (+ `tls.keys`) — a real Windows Chrome
  158 desktop session, decrypted with tshark to read its ClientHello and
  HTTP/2 frames.
- raw ClientHello captures of chrome-headless-shell 160 (same network
  stack as desktop Chrome) for GREASE/extension-shuffle behavior.

TLS layer (all per-connection randomized like BoringSSL):

- record version 0x0301 on the initial ClientHello, 32-byte random
  session ID
- GREASE cipher first; fixed cipher order after (including the
  cca9-before-cca8 quirk)
- leading GREASE extension (empty) + trailing GREASE extension (one zero
  byte) with the 17 real extensions uniformly shuffled between
- supported groups GREASE + X25519MLKEM768/X25519/P-256/P-384, key
  shares for the MLKEM hybrid and plain X25519, MLKEM GREASE share
- signature_algorithms: GREASE + ML-DSA (0x0904-0x0906) + the classic
  eight, in Chrome order
- ECH "grease": outer ECH with random config id / enc / payload
  (payload drawn from the 144/176/240-byte sizes Chrome emits)
- extension 0xCA34 (186 bytes, captured verbatim from the Windows
  session) — undocumented by Chrome, reproduced as-is
- ALPS (0x44cd) with "h2", ALPN h2+http/1.1, compress_certificate
  (brotli), OCSP status_request, etc.

HTTP/2 layer:

- SETTINGS [HEADER_TABLE_SIZE=65536, ENABLE_PUSH=0,
  INITIAL_WINDOW_SIZE=6291456, MAX_HEADER_LIST_SIZE=262144]
- WINDOW_UPDATE (stream 0, 15663105)
- HEADERS on stream 1 with flags 0x25 and priority (exclusive, weight
  256), Chrome's pseudo-header order (:method, :authority, :scheme,
  :path)
- Windows Chrome 158 navigation headers in Chrome's order (sec-ch-ua
  trio, user-agent, accept, sec-fetch-*, accept-encoding with br+zstd,
  accept-language, priority)

## Verified against tls.peet.ws

- JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` (stable across runs)
- Akamai H2 fingerprint `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`
  (hash `52d84b11737d980aef856699f885ca86` — identical to real Chrome)
- Works against Google (GFE), GitHub, Cloudflare, httpbin, and the
  local Go/nginx test servers

## Caveats

- Certificate verification is advisory (warning printed on failure, the
  request proceeds).
- TLS 1.2-only servers fall back to HTTP/1.1 via `http1.go`; the TLS
  side speaks 1.3 only.
- The ECH extension is *grease*, not real ECH: a server with a real ECH
  config for the site will treat it as a stale config and continue with
  the outer ClientHello (this is what Chrome's own grease does).
- Brotli/zstd response bodies are not decoded (stdlib has neither);
  gzip and deflate are. `br`/`zstd` stay compressed unless the server
  chooses gzip.
- Fingerprints rot: Chrome shuffles extensions and rotates its profile
  per release, so plan to re-capture on Chrome's cadence (the captures
  under `attachments/` and `.scratch-chrome/` show how).

## Debug knobs

    CHROMEFP_DEBUG=1   print TLS records, H2 frames, handshake details
    CHROMEFP_NOECH=1   drop the ECH grease extension
    CHROMEFP_NOCCS=1   drop the middlebox-compat CCS
    CHROMEFP_LATECCS=1 send the CCS before the client Finished instead
    CHROMEFP_PARTIAL=n truncate the first H2 flight after n frames
