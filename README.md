# utils::crypt

Perl CPAN module with a binding to OpenSSL (libcrypto and libssl): digests
(md5, sha1, sha256, sha512, hmac) and AES-256-CBC, using the OpenSSL APIs from Perl.

The OpenSSL library can be swapped for another one with the same API (for
instance LibreSSL or a FIPS 140-2 enabled library): the module is a binding to a
dynamically linked third party library, so the library is chosen at build time.

## USAGE

Nothing is exported. Calls are by full name:

```perl
use utils::crypt;

my $hex  = utils::crypt::sha256_hex($data);
my $sum  = utils::crypt::chksum_file($filename, 'sha512');
my $enc  = utils::crypt::AES_256_cbc_encrypt(...);
```

The XS functions are in `lib/utils/crypt.xs`; their `.so` is loaded at the first
call of one of them, not when the module is used (`use utils::crypt` loads
nothing). A call of an XS function without the `.so` built dies with the load
error. The Perl functions and the Digest::SHA / Digest::MD5 functions need no XS.

## BUILD

Uses ExtUtils::MakeMaker, and the OpenSSL headers and libraries of the OS:

```
perl Makefile.PL
make
make test
make install
```

To build and test by hand, after `perl Makefile.PL && make` plain `prove` works:
the tests put `lib/`, `blib/arch` and `blib/lib` on `@INC` themselves.

## TESTS

`t/10crypt.t` needs `Crypt::CBC`, `Crypt::OpenSSL::AES`, `Net::SSLeay`,
`Digest::SHA` and `Digest::MD5` (`TEST_REQUIRES` in `Makefile.PL`).

## CI

`.github/workflows/ci-runner.yml` runs `perl Makefile.PL`, `make` and `make test`
on every push and pull request to `main`.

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
