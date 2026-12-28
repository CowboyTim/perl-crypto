# Util::CRYPT: OpenSSL (libcrypto, libssl) from lib/Util/CRYPT.xs, see README.md.
use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME             => 'Util::CRYPT',
    VERSION_FROM     => 'lib/Util/CRYPT.pm',
    ABSTRACT         => 'Perl extension for using OpenSSL (libcrypto, libssl) digests and AES',
    MIN_PERL_VERSION => '5.032',
    # the XS of the module, from lib/Util/CRYPT.xs (see README.md)
    XSMULTI          => 1,
    XS               => { 'lib/Util/CRYPT.xs' => 'lib/Util/CRYPT.c' },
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
