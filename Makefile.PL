use ExtUtils::MakeMaker;

WriteMakefile(
    NAME                => 'Util::CRYPT',
    VERSION_FROM        => 'CRYPT.pm',
    LIBS                => ['-L/usr/lib -lcrypto -lssl'],
    DEFINE              => '',
    INC                 => '-I.',
    NO_META             => 1,
    NO_MYMETA           => 1,
    OPTIMIZE            => '-O3',
    LINKTYPE            => 'dynamic',
    TEST_REQUIRES      => {
        "base"                => "0",
        "File::Basename"      => "0",
        "File::Path"          => "0",
        "File::Temp"          => "0",
        "Test::More"          => "0.60_01",
        "Digest::SHA"         => "0",
        "Digest::MD5"         => "0",
        "Net::SSLeay"         => "0",
        "Crypt::CBC"          => "0",
        "Crypt::OpenSSL::AES" => "0",
    },
    BUILD_REQUIRES      => {"ExtUtils::MakeMaker" => '7.12'},
);

package MY;
sub test_via_harness {
  my($self, $perl, $tests) = @_;
  local $_ = $self->SUPER::test_via_harness($perl, $tests);
  s/PERL_DL_NONLAZY=1//g;
  return $_;
}

sub test_via_script {
  my($self, $perl, $tests) = @_;
  local $_ = $self->SUPER::test_via_script($perl, $tests);
  s/PERL_DL_NONLAZY=1//g;
  return $_;
}

