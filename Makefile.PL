# utils::crypt: OpenSSL (libcrypto, libssl) from lib/utils/crypt.xs, see README.md.
use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME             => 'utils::crypt',
    VERSION_FROM     => 'lib/utils/crypt.pm',
    ABSTRACT         => 'Perl extension for using OpenSSL (libcrypto, libssl) digests and AES',
    MIN_PERL_VERSION => '5.032',
    # the XS of the module, from lib/utils/crypt.xs (see README.md)
    XSMULTI          => 1,
    XS               => { 'lib/utils/crypt.xs' => 'lib/utils/crypt.c' },
    LIBS             => ['-L/usr/lib -lcrypto -lssl'],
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
