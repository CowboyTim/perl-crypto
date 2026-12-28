use strict; use warnings;
use Test::More tests => 5;
use FindBin;
use lib "$FindBin::Bin/../lib", "$FindBin::Bin/../blib/arch", "$FindBin::Bin/../blib/lib";

# use loads no XS: the .so is loaded at the first call of an XS function
require_ok('utils::crypt');
ok(!defined &utils::crypt::digest, 'use: XS function not loaded yet');

is(utils::crypt::sha256_hex('abc'),
   'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', 'first call loads the .so');
ok(defined &utils::crypt::digest, 'XS function defined after the first call');

my $enc = utils::crypt::aes_256_gcm_encrypt("\x11" x 32, 'x');
ok(length($enc) == 29, 'GCM from the same .so');
