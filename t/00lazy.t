use strict; use warnings;
use Test::More tests => 5;
use FindBin;
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/../blib/arch", "$FindBin::Bin/../blib/lib";

# use loads no XS: the .so is loaded at the first call of an XS function
require_ok('utils::crypt');
ok(!defined &utils::crypt::AES_encrypt, 'use: XS function not loaded yet');

# a Digest::SHA function needs no XS
is(utils::crypt::sha256_hex('abc'),
   'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'digest without XS');
ok(!defined &utils::crypt::AES_encrypt, 'digest: XS function still not loaded');

# the first XS call loads the .so
my $enc = eval { utils::crypt::AES_encrypt("XXXXXXXXXXXXXXXX", "01234567890123456789012345678901") };
ok(defined &utils::crypt::AES_encrypt && defined $enc, 'first XS call loads the .so');
