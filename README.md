[![Gitpod ready-to-code](https://img.shields.io/badge/Gitpod-ready--to--code-908a85?logo=gitpod)](https://gitpod.io/#https://github.com/CowboyTim/perl-crypto)

## DESCRIPTION

This is the perl crypto CPAN module with a binding to openssl (both libssl and libcrypto). This module is a way to use cryptograhic algorithms using the well known and establisched openssl APIs in a perl flavored way.

This also allows the openssl library to be swapped with for instance libressl or a fips 140-2 enabled library, as long as the API stays the same. This is not possible with perl CPAN modules, unless the module is written in perl.

As this  cpan module is a binding to a dynamically linked third party library, a lot more flexibility is introduced together with hardware specific performance improvements.

## BUILD

This is a cpan module that used ExtUtils::MakeMaker. Building is as follows:

```
perl Makefile.PL
make
make install
```

Note that this uses the OS installed openssl library, options to build against a different compiled ssl library are available