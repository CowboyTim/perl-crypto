package utils::crypt;

use strict;
use warnings;

our $VERSION    = '0.01';
our $XS_VERSION = $VERSION;

# The functions are in the XS module lib/utils/crypt.xs (OpenSSL 3.5). Its .so is
# loaded at the first call of one of them, not when this module is used. Calls are
# by full name, e.g. utils::crypt::sha256_hex(...): nothing is exported.
my $xs_loaded;

sub AUTOLOAD {
    our $AUTOLOAD;
    return if $AUTOLOAD =~ m/::DESTROY$/;
    if(!$xs_loaded){
        # the probe of the library paths sets $!; the caller's errno is its own
        local $!;
        require XSLoader;
        XSLoader::load(__PACKAGE__, $XS_VERSION);
        $xs_loaded = 1;
    }
    no strict 'refs';
    die "Undefined subroutine &$AUTOLOAD\n" unless defined &$AUTOLOAD;
    goto &$AUTOLOAD;
}

# The digests (XS: digest(), digest_init()). Default digest for the file checksums:
# UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST, else sha512.
sub _default_alg { return $ENV{UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST} // 'sha512' }

for my $alg (qw(md5 sha1 sha224 sha256 sha384 sha512)){
    no strict 'refs';
    *{"utils::crypt::${alg}"}     = sub { return digest($alg, $_[0]) };
    *{"utils::crypt::${alg}_hex"} = sub { return unpack('H*', digest($alg, $_[0])) };
}

# base64 without padding (as Digest::SHA gives it), from the bits of the data
sub _base64_unpadded {
    my ($bin) = @_;
    my $bits = unpack('B*', $bin);
    my @alphabet = ('A'..'Z', 'a'..'z', '0'..'9', '+', '/');
    my $out = '';
    for(my $i = 0; $i < length($bits); $i += 6){
        my $chunk = substr($bits, $i, 6);
        $chunk .= '0' x (6 - length($chunk));
        $out .= $alphabet[oct("0b$chunk")];
    }
    return $out;
}

# HMAC with a SHA-2 or SHA-1 digest; the base64 is unpadded, as Digest::SHA gives it
for my $alg (qw(sha1 sha256 sha384 sha512)){
    no strict 'refs';
    *{"utils::crypt::hmac_${alg}"}        = sub { return hmac($alg, $_[0], $_[1]) };
    *{"utils::crypt::hmac_${alg}_hex"}    = sub { return unpack('H*', hmac($alg, $_[0], $_[1])) };
    *{"utils::crypt::hmac_${alg}_base64"} = sub { return _base64_unpadded(hmac($alg, $_[0], $_[1])) };
}

# checksum of a file: a file name, a pipe ("cmd |"), or an open filehandle
sub chksum_file {
    my ($file_fn_or_fh, $alg, $cb_sub) = @_;
    $file_fn_or_fh //= '&STDIN';
    $alg           //= _default_alg();

    my ($fh, $do_close);
    my $fd = eval { fileno($file_fn_or_fh) };
    if(!$@ && defined $fd){
        $fh = $file_fn_or_fh;
    } else {
        open($fh, ($file_fn_or_fh =~ m/\|\s*$/ ? $file_fn_or_fh : "<$file_fn_or_fh"))
            or die "Error opening file_fn_or_fh/pipe '$file_fn_or_fh': $!\n";
        $do_close = 1;
    }
    binmode($fh);

    $cb_sub //= sub {
        my $chunk = <$fh>;
        return unless defined $chunk;
        return $chunk;
    };

    my $ctx = digest_init($alg);
    while(defined(my $chunk = $cb_sub->())){
        $ctx->add($chunk);
    }

    if($do_close){
        close $fh or do {
            my $err = $? == -1 ? $! : 'exit='.($?>>8).',signal='.($?&127);
            die "Error closing pipe '$file_fn_or_fh': $err\n";
        };
    }
    return unpack('H*', $ctx->_finish());
}

# checksum of data: a scalar, or a reference to one
sub chksum_data {
    my ($data_or_ref, $alg) = @_;
    my $data = ref($data_or_ref) eq 'SCALAR' ? $$data_or_ref : $data_or_ref;
    return unpack('H*', digest($alg // _default_alg(), $data));
}

sub md5_file    { return chksum_file($_[0], 'md5') }
sub sha256_file { return chksum_file($_[0], 'sha256') }
sub sha512_file { return chksum_file($_[0], 'sha512') }

# the incremental interface: digest_init, digest_add_data, digest_hexdigest
sub digest_add_data {
    my ($ctx, $data) = @_;
    return 0 unless length($data // '');
    $ctx->add($data);
    return length($data);
}

sub digest_hexdigest {
    my ($ctx) = @_;
    return unpack('H*', $ctx->_finish());
}

1;
