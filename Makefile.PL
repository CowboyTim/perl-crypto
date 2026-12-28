# utils::crypt: OpenSSL 3.5 LTS (libcrypto, libssl), see README.md.
#   OPENSSL_PREFIX=<dir> perl Makefile.PL   the static build of build_openssl.sh
#   perl Makefile.PL                        the system's libssl/libcrypto (3.5 or newer)
use strict;
use warnings;
use ExtUtils::MakeMaker;

my $prefix = $ENV{OPENSSL_PREFIX};
my @openssl = $prefix
    ? (
        INC  => "-I$prefix/include",
        LIBS => ["-L$prefix/lib -lssl -lcrypto -ldl -lpthread"],   # no shared build: the static libs
    )
    : (LIBS => ['-lssl -lcrypto']);

WriteMakefile(
    NAME             => 'utils::crypt',
    VERSION_FROM     => 'lib/utils/crypt.pm',
    ABSTRACT         => 'Perl extension for using OpenSSL (libcrypto, libssl) digests and AES',
    MIN_PERL_VERSION => '5.032',
    # the XS of the module, from lib/utils/crypt.xs (see README.md)
    XSMULTI          => 1,
    XS               => { 'lib/utils/crypt.xs' => 'lib/utils/crypt.c' },
    @openssl,
    OPTIMIZE         => '-O3',
    NO_META          => 1,
    TEST_REQUIRES    => {
        "Test::More"          => "0.60_01",
        "File::Temp"          => "0",
        "File::Path"          => "0",
        "Digest::SHA"         => "0",
        "Digest::MD5"         => "0",
        "Net::SSLeay"         => "0",
        "Crypt::CBC"          => "0",
        "Crypt::OpenSSL::AES" => "0",
    },
    BUILD_REQUIRES   => {'ExtUtils::MakeMaker' => '7.12'},
);
