use Test::More tests => 208;

use strict; use warnings;
use FindBin;
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/../blib/arch", "$FindBin::Bin/../blib/lib";

use File::Temp qw(tempdir);
use File::Path qw(mkpath rmtree);

BEGIN { use_ok('utils::crypt') }

local $SIG{__WARN__} = sub {die "WARNING DIE CATCHER:",@_};

my $tmpdirbase = $ENV{TMPDIR} // '/var/tmp';
mkpath($tmpdirbase);
$tmpdirbase = tempdir("XXXXXX_".($ENV{USER} // 'no_user')."_${0}_XXXXXX", DIR => $tmpdirbase, TMPDIR => 1);
mkpath($tmpdirbase);
umask(0022);
chmod 0755, $tmpdirbase
    or die "Error setting permissions on $tmpdirbase: $!\n";
print "# using $tmpdirbase\n";

# checksums for "TEST\n"
my $t_01_data = "TEST\n";
my $t_01_md5    = '2debfdcf79f03e4a65a667d21ef9de14';
my $t_01_sha256 = '13b896d551a100401b0d3982e0729efc2e8d7aeb09a36c0a51e48ec2bd15ea8b';
my $t_01_sha512 = 'cb1e1926239b467c8e9affd7d22cea4993940d1e8f5377a1540d2b58e10be5669888c7e729fc9fe98f1400ca2e68c93075fd26e2806bebd727c71022de47f37b';

# file
{
    my $fn = "$tmpdirbase/fn_00";
    open(my $fh, '>', $fn) or die $!;
    print {$fh} $t_01_data;
    close($fh) or die $!;
    my $checksum = utils::crypt::chksum_file($fn);
    is($checksum, $t_01_sha512, "(file) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file($fn);
    is($sha512sum, $t_01_sha512, "(file) sha512sum ok for $fn");
    is($sha512sum, $checksum, 'default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file($fn);
    is($sha256sum, $t_01_sha256, "(file) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file($fn);
    is($md5sum, $t_01_md5, "(file) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file($fn, 'sha256');
    is($newsha256, $t_01_sha256, "(file) checksum (sha256) ok for $fn, chksum_file default override");
    {
        local $::UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST = 'sha256';
        my $newsha256 = utils::crypt::chksum_file($fn);
        is($newsha256, $t_01_sha256, "(file) checksum (sha256) ok for $fn, chksum_file default override via local global var");
    }
}

# pipe
{
    my $fn = "$tmpdirbase/fn_01";
    open(my $fh, '>', $fn) or die $!;
    print {$fh} $t_01_data;
    close($fh) or die $!;
    my $checksum = utils::crypt::chksum_file("cat $fn|");
    is($checksum, $t_01_sha512,        "(pipe) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file("cat $fn|");
    is($sha512sum, $t_01_sha512,        "(pipe) sha512sum ok for $fn");
    is($sha512sum, $checksum, '(pipe) default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file("cat $fn|");
    is($sha256sum, $t_01_sha256, "(pipe) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file("cat $fn|");
    is($md5sum, $t_01_md5, "(pipe) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file("cat $fn|", 'sha256');
    is($newsha256, $t_01_sha256, "(pipe) checksum (sha256) ok for $fn, chksum_file default override");
}

# filehandle
{
    my $fn = "$tmpdirbase/fn_02";
    open(my $fh, '>', $fn) or die $!;
    print {$fh} $t_01_data;
    close($fh) or die $!;
    open(my $ifh, '<', $fn) or die $!;
    my $checksum = utils::crypt::chksum_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($checksum, $t_01_sha512,        "(fh) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($sha512sum, $t_01_sha512,        "(fh) sha512sum ok for $fn");
    is($sha512sum, $checksum, '(fh) default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($sha256sum, $t_01_sha256, "(fh) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($md5sum, $t_01_md5, "(fh) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file($ifh, 'sha256');
    seek($ifh, 0, 0) or die $!;
    is($newsha256, $t_01_sha256,
        "(fh) checksum (sha256) ok for $fn, chksum_file default override");
}

# in-memory fh
{
    my $fn = "<memory>";
    my $data = $t_01_data;
    open(my $ifh, '<', \$data) or die $!;
    my $checksum = utils::crypt::chksum_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($checksum, $t_01_sha512,        "(fh mem) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($sha512sum, $t_01_sha512,        "(fh mem) sha512sum ok for $fn");
    is($sha512sum, $checksum, '(fh mem) default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($sha256sum, $t_01_sha256, "(fh mem) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file($ifh);
    seek($ifh, 0, 0) or die $!;
    is($md5sum, $t_01_md5, "(fh mem) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file($ifh, 'sha256');
    seek($ifh, 0, 0) or die $!;
    is($newsha256, $t_01_sha256,
        "(fh mem) checksum (sha256) ok for $fn, chksum_file default override");
}

# data
{
    my $fn = "$tmpdirbase/fn_03";
    open(my $fh, '>', $fn) or die $!;
    print {$fh} $t_01_data;
    close($fh) or die $!;
    my $data = do {my $_f; open($_f, '<', $fn); <$_f>};
    is($data, $t_01_data, "data ok");
    my $checksum = utils::crypt::chksum_data($data);
    is($checksum, $t_01_sha512,        "checksum ok for (data) $fn");
    my $sha512sum= utils::crypt::sha512_hex($data);
    is($sha512sum, $t_01_sha512,        "sha512sum ok for (data) $fn");
    is($sha512sum, $checksum, 'default for (data) chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_hex($data);
    is($sha256sum, $t_01_sha256, "sha256sum ok for (data) $fn");
    my $md5sum   = utils::crypt::md5_hex($data);
    is($md5sum, $t_01_md5, "md5sum ok for (data) $fn");
    my $newsha256 = utils::crypt::chksum_data($data, 'sha256');
    is($newsha256, $t_01_sha256, "checksum (sha256) ok for (data) $fn, chksum_file default override");
}

# refdata
{
    my $fn = "$tmpdirbase/fn_04";
    open(my $fh, '>', $fn) or die $!;
    print {$fh} $t_01_data;
    close($fh) or die $!;
    my $indata = do {my $_f; open($_f, '<', $fn); <$_f>};
    my $data = \$indata;
    is($$data, $t_01_data, "data ok");
    my $checksum = utils::crypt::chksum_data($data);
    is($checksum, $t_01_sha512,        "checksum ok for (ref data) $fn");
    my $sha512sum= utils::crypt::sha512_hex($data);
    is($sha512sum, $t_01_sha512,        "sha512sum ok for (ref data) $fn");
    is($sha512sum, $checksum, 'default for (ref data) chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_hex($data);
    is($sha256sum, $t_01_sha256, "sha256sum ok for (ref data) $fn");
    my $md5sum   = utils::crypt::md5_hex($data);
    is($md5sum, $t_01_md5, "md5sum ok for (ref data) $fn");
    my $newsha256 = utils::crypt::chksum_data($data, 'sha256');
    is($newsha256, $t_01_sha256, "checksum (sha256) ok for (ref data) $fn, chksum_file default override");
}

my $empty_md5    = 'd41d8cd98f00b204e9800998ecf8427e';
my $empty_sha256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
my $empty_sha512 = 'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e';

# EMPTY file
{
    my $fn = "$tmpdirbase/fn_empty_00";
    open(my $fh, '>', $fn) or die $!;
    close($fh) or die $!;
    my $checksum = utils::crypt::chksum_file($fn);
    is($checksum, $empty_sha512, "(empty file) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file($fn);
    is($sha512sum, $empty_sha512, "(empty file) sha512sum ok for $fn");
    is($sha512sum, $checksum, 'default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file($fn);
    is($sha256sum, $empty_sha256, "(empty file) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file($fn);
    is($md5sum, $empty_md5, "(empty file) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file($fn, 'sha256');
    is($newsha256, $empty_sha256, "(empty file) checksum (sha256) ok for $fn, chksum_file default override");
}

# EMPTY pipe
{
    my $fn = "$tmpdirbase/fn_empty_01";
    open(my $fh, '>', $fn) or die $!;
    close($fh) or die $!;
    my $checksum = utils::crypt::chksum_file("cat $fn|");
    is($checksum, $empty_sha512, "(empty pipe) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file("cat $fn|");
    is($sha512sum, $empty_sha512, "(empty pipe) sha512sum ok for $fn");
    is($sha512sum, $checksum,
        'default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file("cat $fn|");
    is($sha256sum, $empty_sha256, "(empty pipe) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file("cat $fn|");
    is($md5sum, $empty_md5, "(empty pipe) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file("cat $fn|", 'sha256');
    is($newsha256, $empty_sha256, "(empty pipe) checksum (sha256) ok for $fn, chksum_file default override");
}

# EMPTY fh
{
    my $fn = "$tmpdirbase/fn_empty_02";
    open(my $fh, '>', $fn) or die $!;
    close($fh) or die $!;
    open(my $ifh, '<', $fn) or die $!;
    my $checksum = utils::crypt::chksum_file($ifh);
    is($checksum, $empty_sha512, "(empty fh) checksum ok for $fn");
    my $sha512sum= utils::crypt::sha512_file($ifh);
    is($sha512sum, $empty_sha512, "(empty fh) sha512sum ok for $fn");
    is($sha512sum, $checksum, 'default for chksum_file is to use sha 512, so they need to be the same');
    my $sha256sum= utils::crypt::sha256_file($ifh);
    is($sha256sum, $empty_sha256, "(empty fh) sha256sum ok for $fn");
    my $md5sum   = utils::crypt::md5_file($ifh);
    is($md5sum, $empty_md5, "(empty fh) md5sum ok for $fn");
    my $newsha256 = utils::crypt::chksum_file($ifh, 'sha256');
    is($newsha256, $empty_sha256, "(empty fh) checksum (sha256) ok for $fn, chksum_file default override");
}

# HMAC sha256 hex checks with data
{
    my $data = $t_01_data;
    is(utils::crypt::hmac_sha256_hex($data, 'key'), '8a8393d86c302f68c5781b21bd4ca1e9bbb7974587d5adde9c50332e1d8d6ef5', 'hmac sha256 ok (hex)');
    is(utils::crypt::hmac_sha256_base64($data, 'key'), 'ioOT2GwwL2jFeBshvUyh6bu3l0WH1a3enFAzLh2NbvU', 'hmac sha256 ok (base64)');
}

# HMAC sha256 hex check empty
{
    is(utils::crypt::hmac_sha256_hex('', 'key'), '5d5d139563c95b5967b9bd9a8c9b233a9dedb45072794cd232dc1b74832607d0', 'empty data hmac sha256 ok (hex)');
    is(utils::crypt::hmac_sha256_base64('', 'key'), 'XV0TlWPJW1lnub2ajJsjOp3ttFByeUzSMtwbdIMmB9A', 'empty data hmac sha256 ok (base64)');
}

# HMAC sha256 hex check empty _bis_
{
    no warnings;
    is(utils::crypt::hmac_sha256_hex(), 'b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad', 'empty data hmac sha256 ok (hex)');
    is(utils::crypt::hmac_sha256_base64(), 'thNnmggU2ex3L5XXeMNfxf8Wl8STcVZTxscSFEKSxa0', 'empty data hmac sha256 ok (base64)');
}

# HMAC sha256 hex check wiki example
{
    is(utils::crypt::hmac_sha256_hex('The quick brown fox jumps over the lazy dog', 'key'), 'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8', 'known example data hmac sha256 ok (hex)');
}

# generated with:
#
#   openssl rand 32 -hex
#
my $aes_key_hex = "5e6c727c0547f73f141b25e740f86b2bbcddda3bf628c4d9bc06e8ad40925742";
my $aes_key = pack('H*', $aes_key_hex);
print "# AES key: $aes_key_hex LENGTH=".length($aes_key)."\n";
my $plaintext = 'The quick brown fox jumps over the lazy dog';
my $enc_string_hex = '570cae758c13ac7bb9c7bfb902f6989418ab91419884897f4cf49a0b57dfb264f05c90e95f1c64e0c79945087caf0d94';

# openssl AES 256
{
    my $enc = eval{utils::crypt::AES_encrypt("XXXXXXXXXXXXXXXX", $aes_key)};
    is($@, '', 'no error');
    is(unpack('H*', $enc), '1edfffceb7ea9bdcc47689f1c7ab401a', 'ok enc AES utils::crypt::AES_encrypt()');
    my $dec = eval{utils::crypt::AES_decrypt($enc, $aes_key)};
    is($@, '', 'no error');
    is($dec, 'X'x16, 'AES 265 bit encrypt via openssl binding');
}

# openssl AES 256
{
    my $enc = eval{utils::crypt::AES_encrypt("\x00"x16, $aes_key)};
    is($@, '', 'no error');
    is(unpack('H*', $enc), '094400758d75017f7577c121299e18ed', 'ok enc AES utils::crypt::AES_encrypt(), null byte string');
    my $dec = eval{utils::crypt::AES_decrypt($enc, $aes_key)};
    is($@, '', 'no error');
    is($dec, "\x00"x16, 'AES 265 bit encrypt via openssl binding, null byte string');
}


# openssl aes_256_cbc
{
    my $plaintext = 'The quick brown fox jumps over the lazy dog';
    my $encryptor = utils::crypt::aes_256_cbc_encryptor($aes_key, -iv => "\x00"x16, -header => 'none');
    my $enc = utils::crypt::aes_256_cbc_encrypt_hex($encryptor, $plaintext);
    is($enc, $enc_string_hex, 'encrypted ok (hex): no random salt, no header, fixed iv and aes key');
    my $decryptor = utils::crypt::aes_256_cbc_decryptor($aes_key, -iv => "\x00"x16, -header => 'none');
    my $dec = utils::crypt::aes_256_cbc_decrypt_hex($decryptor, $enc);
    is($dec, $plaintext, 'decrypted ok (hex): no random salt, no header, fixed iv and aes key');
}

# openssl aes_256_cbc_string_encrypt_hex/aes_256_cbc_string_decrypt_hex
{
    my $plaintext = 'The quick brown fox jumps over the lazy dog';
    my $enc = utils::crypt::aes_256_cbc_string_encrypt_hex($aes_key, $plaintext, -iv => "\x00"x16, -header => 'none');
    is($enc, $enc_string_hex, 'string encrypted ok (hex): no random salt, no header, fixed iv and aes key');
    my $dec = utils::crypt::aes_256_cbc_string_decrypt_hex($aes_key, $enc, -iv => "\x00"x16, -header => 'none');
    is($dec, $plaintext, 'string decrypted ok (hex): no random salt, no header, fixed iv and aes key');
}

# openssl aes_256_cbc_string_encrypt/aes_256_cbc_string_decrypt
{
    my $plaintext = 'The quick brown fox jumps over the lazy dog';
    my $enc = utils::crypt::aes_256_cbc_string_encrypt($aes_key, $plaintext, -iv => "\x00"x16, -header => 'none');
    my $dec = utils::crypt::aes_256_cbc_string_decrypt($aes_key, $enc, -iv => "\x00"x16, -header => 'none');
    is($dec, $plaintext, 'string decrypted ok (non hex): no random salt, no header, fixed iv and aes key');
}

# openssl aes_256_cbc_string_encrypt/aes_256_cbc_string_decrypt
{
    my $plaintext = 'The quick brown fox jumps over the lazy dog';
    my $enc = utils::crypt::aes_256_cbc_string_encrypt($aes_key, $plaintext);
    isnt($enc, $enc_string_hex, 'string encrypted ok (hex): random salt, header, random iv, encrypted is different from the fixed');
    my $dec = utils::crypt::aes_256_cbc_string_decrypt($aes_key, $enc);
    is($dec, $plaintext, 'string decrypted ok (non hex): random salt, header, random iv and fixed aes key');
}

# openssl aes_256_cbc_string_encrypt/aes_256_cbc_string_decrypt
{
    my $plaintext = 'The quick brown fox jumps over the lazy dog';
    my $enc = utils::crypt::aes_256_cbc_string_encrypt($aes_key, $plaintext, -header => 'salt');
    isnt($enc, $enc_string_hex, 'string encrypted ok (hex): random salt, header, random iv, encrypted is different from the fixed');
    my $dec = utils::crypt::aes_256_cbc_string_decrypt($aes_key, $enc);
    is($dec, $plaintext, 'string decrypted ok (non hex): random salt, header, random iv and fixed aes key');
}

# openssl AES_256_cbc_encrypt
{
    # see https://wiki.openssl.org/index.php/EVP_Symmetric_Encryption_and_Decryption
    my $aes_key = "01234567890123456789012345678901";
    my $iv = "0123456789012345";
    my $enc_string_hex = "e06f63a711e8b7aa9f9440107d4680a117994380ea31d2a299b95302d439b9702c8e65a99236ec920704915cf1a98a44";
    my $plaintext = 'The quick brown fox jumps over the lazy dog';
    is(length($plaintext), 43, 'plaintext size check:43');
    my $enc_size = utils::crypt::AES_256_cbc_encrypt($plaintext, my $enc, $aes_key, $iv);
    is($enc_size, 48, 'encrypted: no random salt, no header, fixed iv and aes key');
    is(length($enc), 48, 'ciphertext size check:48');
    is(unpack('H*',$enc//''), $enc_string_hex, 'encrypted: no random salt, no header, fixed iv and aes key');

    my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc, my $dec, $aes_key, $iv);
    is($dec_size, 43, 'decrypted: no random salt, no header, fixed iv and aes key');
    is(length($dec), 43, 'ciphertext size check:43');
    is($dec, $plaintext, 'decrypted: no random salt, no header, fixed iv and aes key');
}

# openssl AES_256_cbc_encrypt
{
    # same but use some 0x00 in the input string
    my $aes_key = "01234567890123456789012345678901";
    my $iv = "0123456789012345";
    my $enc_string_hex = "6f9ea63688ccb441bac7ea7460e1fa0c55eee3e00c8f3d77b65fd3b9797715531f9ad22ff636055eabd6424609f46021";
    my $plaintext = "The\x00quick\x00brown\x00fox\x00jumps\x00over\x00the\x00lazy\x00dog";
    is(length($plaintext), 43, 'plaintext size check:43');
    my $enc_size = utils::crypt::AES_256_cbc_encrypt($plaintext, my $enc, $aes_key, $iv);
    is($enc_size, 48, 'encrypted: no random salt, no header, fixed iv and aes key');
    is(length($enc), 48, 'ciphertext size check:48');
    is(unpack('H*',$enc//''), $enc_string_hex, 'encrypted: no random salt, no header, fixed iv and aes key');

    my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc, my $dec, $aes_key, $iv);
    is($dec_size, 43, 'decrypted: no random salt, no header, fixed iv and aes key');
    is(length($dec), 43, 'ciphertext size check:43');
    is($dec, $plaintext, 'decrypted: no random salt, no header, fixed iv and aes key');
}

# openssl AES_256_cbc_encrypt
{
    # same but an empty string
    my $aes_key = "01234567890123456789012345678901";
    my $iv = "0123456789012345";
    my $enc_string_hex = "fe70d794c7d7f339695d22a71db46edf";
    my $plaintext = "";
    is(length($plaintext), 0, 'plaintext size check:0');
    my $enc_size = utils::crypt::AES_256_cbc_encrypt($plaintext, my $enc, $aes_key, $iv);
    is($enc_size, 16, 'encrypted: no random salt, no header, fixed iv and aes key');
    is(length($enc), 16, 'ciphertext size check:16');
    is(unpack('H*',$enc), $enc_string_hex, 'encrypted: no random salt, no header, fixed iv and aes key');

    my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc, my $dec, $aes_key, $iv);
    is($dec_size, 0, 'decrypted: no random salt, no header, fixed iv and aes key');
    is(length($dec), 0, 'ciphertext size check:0');
    is($dec, $plaintext, 'decrypted: no random salt, no header, fixed iv and aes key');
}
{
    # same but an empty string, null IV and null AES KEY
    my $aes_key = "\x00"x32;
    my $iv = "\x00"x16;
    my $enc_string_hex = "1f788fe6d86c317549697fbf0c07fa43";
    my $plaintext = "";
    is(length($plaintext), 0, 'plaintext size check:0');
    my $enc_size = utils::crypt::AES_256_cbc_encrypt($plaintext, my $enc, $aes_key, $iv);
    is($enc_size, 16, 'encrypted: no random salt, no header, fixed iv and aes key');
    is(length($enc), 16, 'ciphertext size check:16');
    is(unpack('H*',$enc), $enc_string_hex, 'encrypted ok');

    my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc, my $dec, $aes_key, $iv);
    is($dec_size, 0, 'decrypted: no random salt, no header, fixed iv and aes key');
    is(length($dec), 0, 'ciphertext size check:0');
    is($dec, $plaintext, 'decrypted ok');
}
{
    # same but an empty string, null IV (default) and null AES KEY
    my $aes_key = "\x00"x32;
    my $enc_string_hex = "1f788fe6d86c317549697fbf0c07fa43";
    my $plaintext = "";
    is(length($plaintext), 0, 'plaintext size check:0');
    my $enc_size = utils::crypt::AES_256_cbc_encrypt($plaintext, my $enc, $aes_key);
    is($enc_size, 16, 'encrypted: no random salt, no header, fixed default null iv and aes key');
    is(length($enc), 16, 'ciphertext size check:16');
    is(unpack('H*',$enc), $enc_string_hex, 'encrypted ok');

    my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc, my $dec, $aes_key);
    is($dec_size, 0, 'decrypted: no random salt, no header, fixed default null iv and aes key');
    is(length($dec), 0, 'ciphertext size check:0');
    is($dec, $plaintext, 'decrypted ok');
}
{
    # same but an empty string, null IV (default) and null AES KEY
    my $nr = 0;
    local $SIG{__WARN__} = sub {$nr++};
    my $aes_key = "\x00"x32;
    my $enc_string_hex = "1f788fe6d86c317549697fbf0c07fa43";
    my $enc_size = utils::crypt::AES_256_cbc_encrypt(my $_i, my $enc, $aes_key);
    is($enc_size, 16, 'encrypted: no random salt, no header, fixed default null iv and aes key');
    is(length($enc), 16, 'ciphertext size check:16');
    is(unpack('H*',$enc), $enc_string_hex, 'encrypted ok');

    my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc, my $dec, $aes_key);
    is($dec_size, 0, 'decrypted: no random salt, no header, fixed default null iv and aes key');
    is(length($dec), 0, 'ciphertext size check:0');
    is($dec, '', 'decrypted ok, empty result after encrypting undef');
    is($nr, 1, 'got 1 warnings');
}

print "# corner case tests\n";

# openssl AES_256_cbc_encrypt special corner cases
{
    local $SIG{__WARN__} = sub {};
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt()};
        like($@, qr/need in parameter/, 'error gotten');
    }

    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(undef, undef, undef)};
        like($@, qr/need in parameter/, 'error gotten');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, undef, undef)};
        like($@, qr/need out parameter/, 'error gotten');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, my $_o, undef)};
        like($@, qr/key must be 32 bytes long/, 'error gotten');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, my $_o, '')};
        like($@, qr/key must be 32 bytes long/, 'error gotten');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, my $_o, "\x00"x1)};
        like($@, qr/key must be 32 bytes long/, 'got error');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, my $out, "\x00"x32)};
        is($@, '', 'no error gotten');
        is($enc_size, 16, 'got 16');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, my $out = '', "\x00"x32)};
        is($@, '', 'no error gotten');
        is($enc_size, 16, 'got 16, concatenated OUT var (was empty)');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt(my $_i, my $out = 'XX', "\x00"x32)};
        is($@, '', 'no error gotten');
        is($enc_size, 16, 'got 16, cleared OUT var');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", my $_o, "\x00"x32, "\x00"x1)};
        like($@, qr/iv key must be 16 bytes long/, 'error gotten, IV wrong size');
    }
    {
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", my $_o, "\x00"x32, '')};
        like($@, qr/iv key must be 16 bytes long/, 'error gotten, IV wrong size');
    }
}
{
    my $enc_cipher = '6db0c67c0cf728b37640f65f0e7db88f5cd217822b08cbad8817dda0f19476684d05a1b1c6a7b5184510b3a0e43b552a';
    my $aes_key = "\x00"x32;
    my $iv = "\x00"x16;
    {
        my $_o;
        # LEAVE THE API DIRECT HERE, don't use a var!
        my $enc_size = eval {utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", $_o, "\x00"x32, "\x00"x16, 'aes-256-cbc', undef, undef, 43)};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted');
        is(unpack('H*', $_o//''), $enc_cipher, 'encrypted ok, 0 IV');
    }
    {
        my ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", $_o, $aes_key, undef, undef, undef, undef, undef), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted');
        is(unpack('H*', $enc_output//''), $enc_cipher, 'encrypted ok, undef IV');
    }
    {
        my ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", $_o, $aes_key, undef, undef, undef, undef, 0), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 16, 'got 16 bytes encrypted, len=0');
        is(unpack('H*', $enc_output//''), '1f788fe6d86c317549697fbf0c07fa43', 'encrypted ok, undef IV');
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, $aes_key);
        is($dec_size, 0, 'decrypted: no random salt, no header, fixed default null iv and aes key');
        is(length($dec), 0, 'ciphertext size check:0');
        is($dec, '', 'decrypted ok, empty result after encrypting undef');
    }
    {
        my ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", $_o, $aes_key, undef, undef, undef, undef, 1), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 16, 'got 16 bytes encrypted, len=1');
        is(unpack('H*', $enc_output//''), '47d8b2499c879bff4d6332dbc0627262', 'encrypted ok, undef IV');
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, $aes_key);
        is($dec_size, 1, 'decrypted: len=1');
        is(length($dec), 1, 'ciphertext size check:1');
        is($dec, 'T', 'decrypted ok, 1 byte result after encrypting undef: T');
    }
    {
        my ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", $_o, $aes_key, undef, undef, undef, undef, 15), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 16, 'got 16 bytes encrypted, len=15');
        is(unpack('H*', $enc_output//''), '40038e5bfa918763aecf7493c981f3aa', 'encrypted ok, undef IV');
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, $aes_key);
        is($dec_size, 15, 'decrypted: len=15');
        is(length($dec), 15, 'ciphertext size check:15');
        is($dec, 'The quick brown', 'decrypted ok, 15 bytes');
    }
    {
        my ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt("The quick brown fox jumps over the lazy dog", $_o, $aes_key, undef, undef, undef, undef, 10_000), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted, len=10_000 > size of string, should clip');
        is(unpack('H*', $enc_output//''), $enc_cipher, 'encrypted ok, undef IV');
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, $aes_key);
        is($dec_size, 43, 'decrypted: len=43');
        is(length($dec), 43, 'ciphertext size check:43');
        is($dec, 'The quick brown fox jumps over the lazy dog', 'decrypted ok, 43 bytes');
    }
}
{
    my $enc_cipher = '100054a3f916d5d468cbef6677f3c633e22a2c23c76647d7bef8664dc401966b1ae23049616cc649bbd5f7a88a615e96';
    my $plaintext = "The quick brown fox jumps over the lazy dog";
    my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", "\x11"x8);
    my $enc_size;
    my $enc_output;
    {
        ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt($plaintext, $_o, @cfg), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted, len=10_000 > size of string, should clip');
        is(unpack('H*', $enc_output//''), $enc_cipher, 'encrypted ok, undef IV');
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg);
        is($dec_size, 43, 'decrypted: len=43');
        is(length($dec), 43, 'ciphertext size check:43');
        is($dec, 'The quick brown fox jumps over the lazy dog', 'decrypted ok, 43 bytes');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some bad password", "\x11"x8);
        my $dec_size = eval{utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/\d{6,}/, 'error openssl code (differs per OpenSSL version)');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", "\x00"x8);
        my $dec_size = eval{utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/\d{6,}/, 'error openssl code (differs per OpenSSL version)');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", undef);
        my $dec_size = eval{utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/\d{6,}/, 'error openssl code (differs per OpenSSL version)');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", "\x00"x1);
        my $dec_size = eval{utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/salt needs to be 8 bytes, got/, 'error wrong salt size openssl');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", "\x00"x10);
        my $dec_size = eval{utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/salt needs to be 8 bytes, got/, 'error wrong salt size openssl');
    }
}
{
    my $enc_cipher = 'd07c25d4860d389a33779b43902ba8ecdb18637b0bf7f315e19f0acf9658131fb19cd7c3099116956898965dd0aca951';
    my $plaintext = "The quick brown fox jumps over the lazy dog";
    my $enc_size;
    my $enc_output;
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", undef);
        ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt($plaintext, $_o, @cfg), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted, len=10_000 > size of string, should clip');
        is(unpack('H*', $enc_output//''), $enc_cipher, 'encrypted ok, undef IV');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", undef);
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg);
        is($dec_size, 43, 'decrypted: len=43');
        is(length($dec), 43, 'ciphertext size check:43');
        is($dec, 'The quick brown fox jumps over the lazy dog', 'decrypted ok, 43 bytes');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00password", "\x14"x8);
        my $dec_size = eval {utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/\d{6,}/, 'error openssl code (differs per OpenSSL version), same correct pass, different salt');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some bad password", undef);
        my $dec_size = eval{utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/\d{6,}/, 'error openssl code (differs per OpenSSL version), bad pass');
    }
}
{
    my $enc_cipher = '6db0c67c0cf728b37640f65f0e7db88f5cd217822b08cbad8817dda0f19476684d05a1b1c6a7b5184510b3a0e43b552a';
    my $plaintext = "The quick brown fox jumps over the lazy dog";
    my $enc_size;
    my $enc_output;
    {
        my @cfg = (undef, undef, "aes-256-cbc", undef, "\x12"x8);
        ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt($plaintext, $_o, @cfg), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted, no pass');
        is(unpack('H*', $enc_output//''), $enc_cipher, 'encrypted ok, no pass');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", undef, "\x12"x8);
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg);
        is($dec_size, 43, 'decrypted: len=43');
        is(length($dec), 43, 'ciphertext size check:43');
        is($dec, 'The quick brown fox jumps over the lazy dog', 'decrypted ok, 43 bytes, no pass');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", undef, "\x13"x8);
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg);
        is($@, '', 'no error, but wrong/different IV: needs to decrypt');
        is($dec_size, 43, 'decrypted: len=43');
        is(length($dec), 43, 'ciphertext size check:43');
        is($dec, 'The quick brown fox jumps over the lazy dog', 'decrypted ok, 43 bytes, no pass');
    }
    {
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00reallybad\x00pass", "\x12"x8);
        my $dec_size = eval {utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg)};
        like($@, qr/\d{6,}/, 'error openssl code (differs per OpenSSL version)');
    }
}

{
    my $enc_cipher = '595b931b2d6113f681e0e50537d805d6431936aa1a3ff28e475dc4537cd418b03c7d568e3e6704127d671f692f5a3c5f';
    my $plaintext = "The quick brown fox jumps over the lazy dog";
    {
        # encrypt
        my @cfg = (undef, undef, "aes-256-cbc", "some\x00pass", "\x12"x8, undef, undef, 'md5');
        my ($enc_size, $enc_output) = eval {my $_o; utils::crypt::AES_256_cbc_encrypt($plaintext, $_o, @cfg), $_o};
        is($@, '', 'no error gotten, no SV used, directly parameters');
        is($enc_size, 48, 'got 48 bytes encrypted, len=10_000 > size of string, should clip');
        is(unpack('H*', $enc_output//''), $enc_cipher, 'encrypted ok, undef IV');
        # decrypt
        my $dec_size = utils::crypt::AES_256_cbc_decrypt($enc_output, my $dec, @cfg);
        is($dec_size, 43, 'decrypted: len=43');
        is(length($dec), 43, 'ciphertext size check:43');
        is($dec, 'The quick brown fox jumps over the lazy dog', 'decrypted ok, 43 bytes');
        # Crypt::CBC wrapper encrypt
        my @crypt_cfg = (undef, $plaintext, -key => "some\x00pass", -literal_key => 0, -keysize => 32, -salt => "\x12"x8, -cipher => 'Crypt::OpenSSL::AES', -header => 'salt');
        {
            my $enc_bis = utils::crypt::aes_256_cbc_string_encrypt_hex(@crypt_cfg);
            is(substr($enc_bis, 32), unpack('H*', $enc_output), 'crypt::cbc with AES openssl cipher does the same');
        }
        {
            my $enc_bis = utils::crypt::aes_256_cbc_string_encrypt_hex(@crypt_cfg, -cipher => 'Rijndael');
            is(substr($enc_bis, 32), unpack('H*', $enc_output), 'crypt::cbc with AES openssl cipher does the same');
        }
        {
            my $enc_bis = utils::crypt::aes_256_cbc_string_encrypt_hex(@crypt_cfg);
            is(substr($enc_bis, 0, 32), '53616c7465645f5f1212121212121212', 'crypt::cbc with AES openssl cipher header check');
        }
    }
}


# ERROR check
{
    eval {utils::crypt::TEST_FAIL()};
    chomp(my $err = $@);
    isnt($@, '', 'correct die as TEST_FAIL is not a sub in utils::crypt: '.$err);
}

END {
    rmtree($tmpdirbase) if $ENV{CLEANUP}//1;
};
