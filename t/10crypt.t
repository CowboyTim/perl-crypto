use strict; use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/../blib/arch", "$FindBin::Bin/../blib/lib";
use File::Temp qw(tempdir);

require_ok('utils::crypt');

# no CPAN module is loaded for any of this
ok(!$INC{'Digest/SHA.pm'} && !$INC{'Digest/MD5.pm'} && !$INC{'Net/SSLeay.pm'},
   'no CPAN digest module loaded');

# digests of "abc" and of the empty string (FIPS 180-4, RFC 1321 examples)
my %abc = (
    md5    => '900150983cd24fb0d6963f7d28e17f72',
    sha1   => 'a9993e364706816aba3e25717850c26c9cd0d89d',
    sha224 => '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7',
    sha256 => 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    sha384 => 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    sha512 => 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
);
for my $alg (sort keys %abc){
    no strict 'refs';
    is(&{"utils::crypt::${alg}_hex"}('abc'), $abc{$alg}, "$alg('abc')");
    is(&{"utils::crypt::${alg}"}('abc'), pack('H*', $abc{$alg}), "$alg('abc') raw");
}
is(utils::crypt::md5_hex(''), 'd41d8cd98f00b204e9800998ecf8427e', 'md5 of empty data');
is(utils::crypt::sha256_hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
   'sha256 of empty data');

# HMAC: RFC 2202 test 1 (sha1), RFC 4231 test 1 and 2 (sha256, sha512 for test 2)
my $key20 = "\x0b" x 20;
is(utils::crypt::hmac_sha1_hex($key20, 'Hi There'), 'b617318655057264e28bc0b6fb378c8ef146be00',
   'hmac sha1 RFC 2202 test 1');
is(utils::crypt::hmac_sha256_hex($key20, 'Hi There'),
   'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7', 'hmac sha256 RFC 4231 test 1');
is(utils::crypt::hmac_sha256_hex('Jefe', 'what do ya want for nothing?'),
   '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843', 'hmac sha256 RFC 4231 test 2');
is(utils::crypt::hmac_sha512_hex('Jefe', 'what do ya want for nothing?'),
   '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
   'hmac sha512 RFC 4231 test 2');
is(utils::crypt::hmac_sha256_base64('Jefe', 'what do ya want for nothing?'),
   'W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM', 'hmac sha256 base64 (unpadded)');
is(unpack('H*', utils::crypt::hmac_sha256('Jefe', 'what do ya want for nothing?')),
   '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843', 'hmac sha256 raw');

# incremental digest, same result as one call
my $ctx = utils::crypt::digest_init('sha256');
utils::crypt::digest_add_data($ctx, 'a');
utils::crypt::digest_add_data($ctx, 'bc');
is(utils::crypt::digest_hexdigest($ctx), $abc{sha256}, 'incremental sha256 equals one call');
is(utils::crypt::digest_hexdigest($ctx), $abc{sha256}, 'a taken digest gives the same again');
eval { $ctx->add('more') };
like($@, qr/already taken/, 'no data after the digest was taken');

# files: name, filehandle, pipe, scalar and scalar reference, default digest
my $dir = tempdir(CLEANUP => 1);
my $fn  = "$dir/abc.txt";
open(my $out, '>', $fn) or die "$fn: $!";
binmode($out); print $out 'abc'; close($out);
is(utils::crypt::chksum_file($fn, 'sha256'), $abc{sha256}, 'file name');
is(utils::crypt::sha256_file($fn), $abc{sha256}, 'sha256_file');
is(utils::crypt::md5_file($fn), $abc{md5}, 'md5_file');
open(my $in, '<', $fn) or die "$fn: $!";
is(utils::crypt::chksum_file($in, 'sha256'), $abc{sha256}, 'filehandle');
close($in);
is(utils::crypt::chksum_file("cat $fn|", 'sha256'), $abc{sha256}, 'pipe');
is(utils::crypt::chksum_file($fn), $abc{sha512}, 'default digest is sha512');
{
    local $ENV{UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST} = 'sha256';
    is(utils::crypt::chksum_file($fn), $abc{sha256}, 'UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST');
}
is(utils::crypt::chksum_data('abc', 'sha256'), $abc{sha256}, 'chksum_data');
is(utils::crypt::chksum_data(\'abc', 'sha256'), $abc{sha256}, 'chksum_data of a scalar ref');

# errors die, never return a wrong digest
eval { utils::crypt::digest('no-such-digest', 'x') };
like($@, qr/no digest no-such-digest/, 'unknown digest dies');
eval { utils::crypt::digest('sha256', undef) };
like($@, qr/needs data/, 'undef data dies');
eval { utils::crypt::hmac_sha256_hex(undef, 'x') };
like($@, qr/needs a key/, 'undef hmac key dies');
eval { utils::crypt::chksum_file("$dir/missing") };
like($@, qr/Error opening/, 'missing file dies');
eval { utils::crypt::AES_256_cbc_encrypt('x') };
like($@, qr/Undefined subroutine/, 'removed CBC functions are gone');

done_testing();
