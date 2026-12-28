# PLAN

Open work for `utils::crypt`. Decided: OpenSSL 3.5 LTS (3.5.x, support to 2030),
AES-256-GCM for new data, CBC only to read old data.

## Goal

`utils::crypt` is our own XS module. It uses no CPAN module at run time, only
OpenSSL 3.5 LTS (linked in, see phase 0), and it is good enough to carry TLS on
a non-blocking socket in userspace.

## Phases

### 0. Cleanup and scaffolding (done: OpenSSL 3.5.9, static, linked in)

- Build OpenSSL 3.5 LTS from a pinned tarball into its own directory
  (`build_openssl.sh`), not the system's 3.0 (end of life Sep 2026).
- `Makefile.PL`: use that build (`OPENSSL_PREFIX`), fail on anything older than 3.5.
- XS: `#error` when the headers are older than 3.5.
- Tests keep running with the CPAN modules until phase 1 replaces them.
- Verified: `build_openssl.sh` builds 3.5.9 (sha256 checked) and the module links it
  statically (`ldd` shows no libssl/libcrypto). Cross build for armhf: not done yet
  (no `arm-linux-gnueabihf-gcc` on this host).

### 1. No CPAN modules (done: digests, HMAC, files in XS; CBC removed, no legacy formats)

- Digests (md5, sha1, sha224/256/384/512, hmac) through `EVP_Digest*` / `HMAC` in
  the XS; the Digest::SHA / Digest::MD5 fallback in `AUTOLOAD` goes.
- AES through the EVP API in the XS; `Crypt::OpenSSL::AES` goes.
- CBC is removed, not replaced (no legacy formats to read).
- Test expectations come from NIST CAVP vectors and the `openssl` CLI, not from
  the old CPAN output. This also settles tests 74-78, which expect a value that
  neither the module nor the CLI produces for "no salt, no header, zero IV".
- `TEST_REQUIRES` keeps only core modules (Test::More, File::Temp, File::Path).

### 2. AES-256-GCM (done: XS, tests/11gcm.t against the McGrew-Viega vectors)

- `utils::crypt::aes_256_gcm_encrypt($key, $plain, $aad)` returns nonce, tag
  and ciphertext; decrypt checks the tag and dies on mismatch.
- Random 96-bit nonce from `RAND_bytes`; the caller never passes an IV.
- CBC is dropped entirely: no legacy data has to be read (decided).
- Nonce reuse with the same key is documented as fatal.

### 3. TLS on a socket

- Memory BIOs over a non-blocking fd; `SSL_get_error` `WANT_READ`/`WANT_WRITE`
  becomes the fd's `select()` interest.
- `tls_client($fd, $hostname, $ca)` and `tls_server($fd, $cert, $key)`, then
  `tls_read`, `tls_write`, `tls_shutdown`.
- Certificate verification on by default; TLS 1.2 and newer only.
- Test: handshake and echo against a local server (forked, like `t/09`).

### 4. Integration (later, needs a decision)

- Which sockets get TLS: the route receiver, `httpd`, or nothing (libcurl already
  covers HTTPS clients).

## Open questions

- ARMv6 (the Pi Zero W): OpenSSL 3.5 must build and pass its tests there. Not yet
  checked; the cross build for armhf is part of phase 0.
- Shipping the library: a static OpenSSL inside the module's `.so`, or a shared
  `libcrypto` from the `.deb`.

### 5. RSA

- Key generation through `EVP_PKEY_keygen` (OpenSSL 3.5 API), 2048 bits minimum,
  3072 the default; the size is the caller's choice, never below 2048.
- Signatures: RSA-PSS with SHA-256 or SHA-384 for new code (`EVP_DigestSign` /
  `EVP_DigestVerify`); PKCS#1 v1.5 only where a format needs it (certificates in TLS).
- Encryption: RSA-OAEP with SHA-256 only. No PKCS#1 v1.5 encryption (padding oracles).
- Keys in and out as DER and PEM (`OSSL_DECODER`/`OSSL_ENCODER`), so no PEM parser
  of our own. Private keys never leave as plain text unless the caller asks for it.
- Tests: NIST CAVP SigVer (PSS, PKCS#1 v1.5) and OAEP vectors, plus round trips,
  a tampered signature and a wrong key that must be refused.
- Needed by phase 3: certificate and handshake signatures (RSA-PSS for TLS 1.3).
