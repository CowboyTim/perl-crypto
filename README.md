# utils::crypt

Digests, HMAC and AES-256-GCM on OpenSSL 3.5 LTS (libcrypto), as a Perl XS module.
It uses no CPAN module: only the XS, OpenSSL and core Perl. See `PLAN.md`.

Nothing is exported. Calls are by full name:

```perl
use utils::crypt;

my $hex  = utils::crypt::sha256_hex($data);
my $raw  = utils::crypt::sha512($data);
my $mac  = utils::crypt::hmac_sha256_hex($key, $data);
my $sum  = utils::crypt::chksum_file($filename, 'sha512');   # file, "cmd |" or filehandle

my $ctx = utils::crypt::digest_init('sha256');               # incremental
utils::crypt::digest_add_data($ctx, $chunk);
my $hex2 = utils::crypt::digest_hexdigest($ctx);
```

Digests: md5, sha1, sha224, sha256, sha384, sha512 (`_hex` variants). HMAC:
`hmac_sha1|sha256|sha384|sha512` with `_hex` and `_base64` (unpadded) variants.
The default digest of `chksum_file` is sha512, or `UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST`.

The XS functions are in `lib/utils/crypt.xs`; their `.so` is loaded at the first
call of one of them, not when the module is used (`use utils::crypt` loads nothing).

## BUILD

OpenSSL 3.5 or newer is required (the XS refuses older headers). Two ways:

```
OPENSSL_PREFIX=$PWD/openssl-3.5.9-install perl Makefile.PL   # static build of build_openssl.sh
perl Makefile.PL                                             # the system's libssl/libcrypto
make
make test
make install
```

`build_openssl.sh` downloads OpenSSL 3.5.9 (sha256 checked) into `openssl-dl/` and
builds it static into the prefix; `CROSS_COMPILE` and `OPENSSL_TARGET` cross-build.
Build time is that of OpenSSL itself. To build and test by hand, after
`perl Makefile.PL && make`, plain `prove` works: the tests put `lib/`, `blib/arch`
and `blib/lib` on `@INC` themselves.

## AES-256-GCM

Authenticated encryption (NIST SP 800-38D), with OpenSSL's EVP API in the XS:

```perl
my $blob  = utils::crypt::aes_256_gcm_encrypt($key32, $plaintext, $aad);  # aad optional
my $plain = utils::crypt::aes_256_gcm_decrypt($key32, $blob, $aad);       # dies on a bad tag
```

`$blob` is `nonce (12) . tag (16) . ciphertext`. The nonce is random per call.
A 96-bit random nonce is safe for about 2^32 messages under one key; rotate keys
before that. `aes_256_gcm_encrypt_iv($key, $iv, $plaintext, $aad)` takes the nonce
from the caller and returns `(ciphertext, tag)`: for test vectors and protocols
that fix the nonce. Reusing a nonce with the same key breaks GCM.

## NOT in this module

No CBC (new data uses GCM; old data is not read). No FIPS mode switch: OpenSSL's
own configuration decides that, outside this module.

## TESTS

`t/10crypt.t` (digests, HMAC, files, errors), `t/11gcm.t` (GCM vectors and
failures), `t/00lazy.t` (loading). No test needs a CPAN module.
