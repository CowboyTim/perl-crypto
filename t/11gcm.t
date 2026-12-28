use strict; use warnings;
use Test::More;
use FindBin;
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/../blib/arch", "$FindBin::Bin/../blib/lib";

require_ok('utils::crypt');

sub h { pack('H*', $_[0]) }
sub hx { unpack('H*', $_[0]) }

# AES-256-GCM test cases from McGrew and Viega, "The Galois/Counter Mode of
# Operation" (test cases 13, 14 and 16 of the GCM spec)
my @vectors = (
    {   name => 'tc13: empty plaintext, no aad',
        key  => '00' x 32, iv => '00' x 12, pt => '', aad => '',
        ct   => '', tag => '530f8afbc74536b9a963b4f1c4cb738b',
    },
    {   name => 'tc14: one zero block, no aad',
        key  => '00' x 32, iv => '00' x 12, pt => '00' x 16, aad => '',
        ct   => 'cea7403d4d606b6e074ec5d3baf39d18', tag => 'd0d1c8a799996bf0265b98b5d48ab919',
    },
    {   name => 'tc16: 60 bytes plaintext with 20 bytes aad',
        key  => 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
        iv   => 'cafebabefacedbaddecaf888',
        pt   => 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
        aad  => 'feedfacedeadbeeffeedfacedeadbeefabaddad2',
        ct   => '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662',
        tag  => '76fc6ece0f4e1768cddf8853bb2d551b',
    },
);

for my $v (@vectors){
    my ($ct, $tag) = utils::crypt::aes_256_gcm_encrypt_iv(h($v->{key}), h($v->{iv}), h($v->{pt}), h($v->{aad}));
    is(hx($ct),  $v->{ct},  "$v->{name}: ciphertext");
    is(hx($tag), $v->{tag}, "$v->{name}: tag");
    # the blob format nonce . tag . ciphertext opens with the same key and aad
    my $blob = h($v->{iv}) . h($v->{tag}) . h($v->{ct});
    is(hx(utils::crypt::aes_256_gcm_decrypt(h($v->{key}), $blob, h($v->{aad}))), $v->{pt},
       "$v->{name}: decrypt");
}

# random nonce API: round trip for several sizes, blob = nonce . tag . ciphertext
my $key = h('11' x 32);
for my $len (0, 1, 15, 16, 17, 1000){
    my $pt   = join '', map { chr(($_ * 7) % 256) } 0 .. $len-1;
    my $blob = utils::crypt::aes_256_gcm_encrypt($key, $pt, 'header');
    is(length($blob), 28 + $len, "blob length for $len bytes");
    is(utils::crypt::aes_256_gcm_decrypt($key, $blob, 'header'), $pt, "round trip $len bytes");
}

# every call gets a fresh random nonce
my $b1 = utils::crypt::aes_256_gcm_encrypt($key, 'same message');
my $b2 = utils::crypt::aes_256_gcm_encrypt($key, 'same message');
isnt(substr($b1, 0, 12), substr($b2, 0, 12), 'nonce differs per message');
isnt($b1, $b2, 'ciphertext differs per message');

# failures: each must die, never return data
my $blob = utils::crypt::aes_256_gcm_encrypt($key, 'secret data', 'aad');
my $flip = sub { my ($s, $i) = @_; substr($s, $i, 1) ^= "\x01"; $s };
eval { utils::crypt::aes_256_gcm_decrypt($key, $flip->($blob, 13), 'aad') };
like($@, qr/authentication failed/, 'flipped tag byte is refused');
eval { utils::crypt::aes_256_gcm_decrypt($key, $flip->($blob, 30), 'aad') };
like($@, qr/authentication failed/, 'flipped ciphertext byte is refused');
eval { utils::crypt::aes_256_gcm_decrypt($key, $blob, 'other aad') };
like($@, qr/authentication failed/, 'wrong aad is refused');
eval { utils::crypt::aes_256_gcm_decrypt(h('22' x 32), $blob, 'aad') };
like($@, qr/authentication failed/, 'wrong key is refused');
eval { utils::crypt::aes_256_gcm_decrypt($key, substr($blob, 0, 27), 'aad') };
like($@, qr/blob too short/, 'short blob is refused');
eval { utils::crypt::aes_256_gcm_encrypt('short key', 'x') };
like($@, qr/key must be 32 bytes/, 'short key is refused (encrypt)');
eval { utils::crypt::aes_256_gcm_decrypt('short key', $blob) };
like($@, qr/key must be 32 bytes/, 'short key is refused (decrypt)');
eval { utils::crypt::aes_256_gcm_encrypt_iv($key, 'short iv', 'x') };
like($@, qr/iv must be 12 bytes/, 'short iv is refused');

done_testing();
