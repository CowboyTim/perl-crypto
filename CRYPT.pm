package Util::CRYPT;

use strict; use warnings;
use base qw(Exporter);
use vars qw($AUTOLOAD);

our $VERSION = '0.01';

our @EXPORT    = ();
our @EXPORT_OK = qw(
    chksum_file
    chksum_data
    digest_init
    digest_hexdigest
    digest_add_data
    sha512_file
    sha256_file
    md5_file
    sha256_hex
    sha256
    sha512_hex
    sha512
    md5_hex
    hmac_sha256_base64
    hmac_sha256_hex
    hmac_sha256
    hmac_sha1_hex
    AES_encrypt
    AES_decrypt
    aes_256_cbc
    aes_256_cbc_encryptor
    aes_256_cbc_decryptor
    aes_256_cbc_encrypt_hex
    aes_256_cbc_decrypt_hex
    aes_256_cbc_add_data
    aes_256_cbc_finish
    aes_256_cbc_string_decrypt_hex
    aes_256_cbc_string_encrypt_hex
    aes_256_cbc_data_decrypt_hex
    aes_256_cbc_data_encrypt_hex
    aes_256_cbc_string_decrypt
    aes_256_cbc_string_encrypt
    AES_256_cbc_encrypt
    AES_256_cbc_decrypt
    EVP_cbc
);

eval {
    require XSLoader;
    XSLoader::load('Util::CRYPT', $VERSION);
};
if($@){
    die $@;
}

our ($_crypto_initialized, $_cpan_digest_initialized, $_crypto_module_loaded);

sub md5_file {
    my ($input) = @_;
    return chksum_file($input, 'md5');
}

sub sha512_file {
    my ($input) = @_;
    return chksum_file($input, 'sha512');
}

sub sha256_file {
    my ($input) = @_;
    return chksum_file($input, 'sha256');
}

sub sha512_hex {
    my ($input) = @_;
    return chksum_data($input, 'sha512');
}

sub sha256_hex {
    my ($input) = @_;
    return chksum_data($input, 'sha256');
}

sub md5_hex {
    my ($input) = @_;
    return chksum_data($input, 'md5');
}

sub chksum_file {
    my ($file_fn_or_fh, $digest_method, $cb_sub) = @_;

    # open fh + default
    $file_fn_or_fh //= '&STDIN';
    my ($fh, $do_close);
    my $fd = eval {fileno($file_fn_or_fh)};
    if(!$@ && defined $fd){
        $fh = $file_fn_or_fh;
    } else {
        open($fh, ($file_fn_or_fh =~ m/\|\s*$/ ? $file_fn_or_fh : "<$file_fn_or_fh"))
            or die "Error opening file_fn_or_fh/pipe '$file_fn_or_fh': $!\n";
        $do_close = 1;
    }
    binmode($fh);

    # default data retrieval callback subroutine
    $cb_sub //= sub {
        my $_data = <$fh>;
        return unless defined $_data;
        return $_data;
    };

    # init the digester, add data
    my $ctx = digest_init($digest_method);
    while(defined(my $_d_chunk = $cb_sub->())){
        digest_add_data($ctx, $_d_chunk);
    }

    # cleanup if we opened the FH
    if($do_close){
        close $fh or do {
            my $err = $? == -1?$!:'exit='.($?>>8).',signal='.($?&127);
            die "Error closing pipe '$file_fn_or_fh': $err\n";
        };
    }
    
    # return result
    return digest_hexdigest($ctx);
}

sub digest_add_data {
    my ($ctx, $_d_chunk) = @_;
    return 0 unless length($_d_chunk//'');
    Net::SSLeay::EVP_DigestUpdate($ctx, $_d_chunk);
    return length($_d_chunk);
}

sub digest_hexdigest {
    my ($ctx) = @_;
    # resulting binary digest value
    my $bin_hex_digest = Net::SSLeay::EVP_DigestFinal($ctx);
    Net::SSLeay::EVP_MD_CTX_destroy($ctx);
    # digest/ssl error check
    die_if_ssl_error();
    # return hex digest value
    return unpack('H*', $bin_hex_digest);
}

sub chksum_data {
    my ($data_or_ref, $digest_method) = @_;
    my $is_scalar_ref = eval {no warnings 'void';$$data_or_ref;return 1};
    my $in_mem_fh;
    if($is_scalar_ref){
        open($in_mem_fh, '<',  $data_or_ref) or die "Error memfd: $!\n";
    } else {
        open($in_mem_fh, '<', \$data_or_ref) or die "Error memfd: $!\n";
    }
    return chksum_file($in_mem_fh, $digest_method);
}

sub digest_init {
    my ($digest_method) = @_;
    $_crypto_initialized //= crypto_init();
    Net::SSLeay::ERR_clear_error();
    {
        no warnings 'once';
        $digest_method //= $ENV{UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST} // $::UTIL_CRYPT_DEFAULT_CHECKSUM_DIGEST // 'sha512';
    }
    my $rv  = Net::SSLeay::EVP_get_digestbyname($digest_method);
    die_if_ssl_error();
    my $ctx = Net::SSLeay::EVP_MD_CTX_create();
    die_if_ssl_error();
    Net::SSLeay::EVP_DigestInit($ctx, $rv);
    die_if_ssl_error();
    return $ctx;
}

sub chksum_reinit {
    $_crypto_initialized      = undef;
    $_cpan_digest_initialized = undef;
    return;
}

sub aes_256_cbc {
    my ($aes_key, %args) = @_;

    eval {require Crypt::CBC};
    die $@ if $@;

    # default to a header with a salt for OpenSSL compatibility, delete the
    # -cipher, as we might override it with an ENV variable.
    $args{-header} //= 'salt';
    $args{-key}    //= $aes_key if defined $aes_key;
    my $cipher = delete $args{-cipher};
    my $cbc = Crypt::CBC->new(
        -cipher  => $args{-cipher} // $ENV{UTIL_CRYPT_DEFAULT_CBC_CIPHER} // $::UTIL_CRYPT_DEFAULT_CBC_CIPHER // 'Crypt::OpenSSL::AES',
        (defined $args{-key}?(
            -keysize => length($args{-key})
        ):()),
        -nodeprecate=>1,
        %args,
    );
    return $cbc;
}

sub aes_256_cbc_encryptor {
    my $cbc = aes_256_cbc(@_);
    $cbc->start('E');
    return $cbc;
}

sub aes_256_cbc_decryptor {
    my $cbc = aes_256_cbc(@_);
    $cbc->start('D');
    return $cbc;
}

sub aes_256_cbc_data_decrypt_hex {
    my ($aes_key, $inciphertext) = @_;
    # in fact the same as aes_256_cbc_string_decrypt_hex
    return aes_256_cbc_decrypt_hex(aes_256_cbc($aes_key), $inciphertext);
}

sub aes_256_cbc_data_encrypt_hex {
    my ($aes_key, $inplaintext) = @_;
    # in fact the same as aes_256_cbc_string_encrypt_hex
    return aes_256_cbc_encrypt_hex(aes_256_cbc($aes_key), $inplaintext);
}

sub aes_256_cbc_string_encrypt_hex {
    my ($aes_key, $inplaintext, %args) = @_;
    my $ecbc = aes_256_cbc_encryptor($aes_key, %args);
    my $outciphertext = aes_256_cbc_add_data($ecbc, $inplaintext);
    $outciphertext   .= aes_256_cbc_finish($ecbc);
    return unpack('H*', $outciphertext);
}

sub aes_256_cbc_string_decrypt_hex {
    my ($aes_key, $inciphertext, %args) = @_;
    my $dcbc = aes_256_cbc_decryptor($aes_key, %args);
    my $outplaintext = aes_256_cbc_add_data($dcbc, pack('H*',$inciphertext));
    $outplaintext   .= aes_256_cbc_finish($dcbc);
    return $outplaintext;
}

sub aes_256_cbc_string_encrypt {
    my ($aes_key, $inplaintext, %args) = @_;
    my $ecbc = aes_256_cbc_encryptor($aes_key, %args);
    my $outciphertext = aes_256_cbc_add_data($ecbc, $inplaintext);
    $outciphertext   .= aes_256_cbc_finish($ecbc);
    return $outciphertext;
}

sub aes_256_cbc_string_decrypt {
    my ($aes_key, $inciphertext, %args) = @_;
    my $dcbc = aes_256_cbc_decryptor($aes_key, %args);
    my $outplaintext = aes_256_cbc_add_data($dcbc, $inciphertext);
    $outplaintext   .= aes_256_cbc_finish($dcbc);
    return $outplaintext;
}

sub aes_256_cbc_add_data {
    my ($cbc, $data) = @_;
    return $cbc->crypt($data);
}

sub aes_256_cbc_finish {
    my ($cbc) = @_;
    return $cbc->finish();
}

sub aes_256_cbc_encrypt_hex {
    my ($cbc, $plaintxt) = @_;
    return $cbc->encrypt_hex($plaintxt);
}

sub aes_256_cbc_decrypt_hex {
    my ($cbc, $ciphertxt) = @_;
    return $cbc->decrypt_hex($ciphertxt);
}

sub get_ssl_error {
    my $errstr = '';
    while(my $err = Net::SSLeay::ERR_get_error()){
        $errstr .= "$err:".Net::SSLeay::ERR_error_string($err);
    }
    return $errstr if length($errstr);
    return '';
}

sub die_if_ssl_error {
    my ($die_reason) = @_;
    $die_reason //= '';
    $die_reason  .= ': ' if length($die_reason);
    my $errstr = get_ssl_error();
    die "$die_reason$errstr\n" if length($errstr);
}

sub AUTOLOAD {
    my (@args) = @_;
    $_cpan_digest_initialized //= _init_cpan_digest();
    no strict 'refs';
    my $method = $AUTOLOAD =~ s/.*:://gr;
    if($method =~ m/md5/){
        *{$method} = *{"Digest::MD5::$method"};
    } else {
        *{$method} = *{"Digest::SHA::$method"};
    }
    if(!UNIVERSAL::can("Util::CRYPT", $method)){
        die "No such method $AUTOLOAD supported\n";
    }
    local $SIG{__WARN__} = sub {
        die @_ if $_[0] =~ m/^Use of inherited AUTOLOAD for non-method $AUTOLOAD()/;
    };
    return &{$AUTOLOAD}(@args);
}

sub _init_cpan_digest {
    return $_cpan_digest_initialized //= do {
        eval {require Digest::SHA};
        die $@ if $@;
        eval {require Digest::MD5};
        die $@ if $@;
        1;
    }
}

sub _load_crypto_cpan_module {
    eval {require Net::SSLeay};
    die $@ if $@;
    return 1;
}

sub crypto_init {
    $_crypto_module_loaded //= _load_crypto_cpan_module();
    Net::SSLeay::load_error_strings();
    Net::SSLeay::ERR_clear_error();
    if($ENV{UTIL_CRYPT_FIPS_ENABLED} // $::UTIL_CRYPT_FIPS_ENABLED // do '/proc/sys/crypto/fips_enabled'){
        # FIXME: Net::SSLeay::FIPS_mode_set() just prints and deletes the error
        eval {
            Net::SSLeay::FIPS_mode_set(1)
                or die_if_ssl_error("Error enabling FIPS");
            return;
        };
        if($@){
            chomp(my $err = $@);
            die "$err\n";
        }
    }
    # same as Net::SSLeay::initialize()
    Net::SSLeay::SSLeay_add_ssl_algorithms();    # Important!
    Net::SSLeay::randomize();
    Net::SSLeay::ENGINE_load_builtin_engines();  # If you want built-in engines
    Net::SSLeay::ENGINE_register_all_complete(); # If you want built-in engines
    Net::SSLeay::ERR_clear_error();
    return 1;
}

1;
