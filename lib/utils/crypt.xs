#define PERL_NO_GET_CONTEXT

#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

#include <openssl/conf.h>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <openssl/opensslv.h>

/* OpenSSL 3.5 LTS is the lowest supported (see PLAN.md) */
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "utils::crypt needs OpenSSL 3.5 or newer (headers: OPENSSL_VERSION_TEXT)"
#endif

typedef uint32_t uint32_t_a4 __attribute__ ((aligned(4)));

MODULE = utils::crypt   PACKAGE = utils::crypt

PROTOTYPES: DISABLE

SV * AES_decrypt(SV *in_data, SV *aes_key)
ALIAS:
    AES_encrypt = 1
PREINIT:
    int r = 0;
    STRLEN insize = 0, keysize = 0;
    AES_KEY ssl_aes_key;
CODE:
    if(!SvPOK(in_data))
        XSRETURN_UNDEF;

    insize = SvCUR(in_data);
    /* do we have enough data? A more perl-style way would be to pad with 0x00? */
    if(insize != AES_BLOCK_SIZE)
        croak("data size not exact blocksize (%d bytes), got %d bytes", AES_BLOCK_SIZE, (int)insize);

    /* AES key checks */
    if(!SvPOK(aes_key))
        croak("aes key must be a scalar, of size 16, 24 or 32 bytes long");
    keysize = SvCUR(aes_key);
    if(keysize != 16 && keysize != 24 && keysize != 32)
        croak("aes key must be 16, 24 or 32 bytes long");

    /* prepare a new out SV */
    RETVAL = newSV(insize);
    SvPOK_only(RETVAL);

    /* execute */
    if(ix){
        r = AES_set_encrypt_key(SvPV_nolen(aes_key), SvCUR(aes_key)*8, &ssl_aes_key);
        if(r != 0)
            croak("aes set encrypt key failed %d", r);
        AES_encrypt(SvPVx_nolen(in_data), SvPV_nolen(RETVAL), &ssl_aes_key);
    } else {
        r = AES_set_decrypt_key(SvPV_nolen(aes_key), SvCUR(aes_key)*8, &ssl_aes_key);
        if(r != 0)
            croak("aes set decrypt key failed %d", r);
        AES_decrypt(SvPVx_nolen(in_data), SvPV_nolen(RETVAL), &ssl_aes_key);
    }
    /* AES writes one block into the buffer, the SV must know its length */
    SvCUR_set(RETVAL, insize);
    *SvEND(RETVAL) = '\0';
OUTPUT:
	RETVAL

UV EVP_cbc(SV *in_data=NULL, SV *out_data=NULL, SV *key=NULL, SV *iv=NULL, SV *cipher_name=NULL, SV *pass=NULL, SV *salt=NULL, SV *len=NULL, SV *cnt=NULL, SV *salt_digest=NULL)
ALIAS:
    AES_256_cbc_encrypt = 1
    AES_256_cbc_decrypt = 2
PREINIT:
    STRLEN in_size = 0, pass_size = 0;

    int t_len = 0;
    int t_size = 0;

    int salt_ok = 0;
    int pass_ok = 0;
    int key_ok  = 0;

    unsigned char *iv_ptr = NULL;
    unsigned char *key_ptr = NULL;
    unsigned char *pass_ptr = NULL;
    unsigned char *salt_ptr = NULL;

    unsigned char *r_buf_ptr = NULL;

    unsigned char e_key[EVP_MAX_KEY_LENGTH] = {0};
    unsigned char e_iv[EVP_MAX_IV_LENGTH] = {0};

    unsigned int nr_rnds = 1;
PPCODE:
    /* var checks */
    if(in_data == NULL || in_data == &PL_sv_undef)
        croak("need in parameter");
    SvPV(in_data, in_size);
    if(len != NULL && SvOK(len) && SvIOK(len) && SvIV(len) <= in_size && SvIV(len) >= 0)
        in_size = SvIV(len);
    if(cnt != NULL && SvOK(cnt) && SvIOK(cnt) && SvIV(cnt) > 0 && SvIV(cnt) <= 255)
        nr_rnds = SvIV(cnt);
    if(out_data == NULL || out_data == &PL_sv_undef)
        croak("need out parameter");

    /* initialize openssl */
    OpenSSL_add_all_algorithms();

    /* which cipher to use */
    const EVP_CIPHER *cipher = NULL;
    if(ix != 1 && ix != 2 && (cipher_name != NULL && SvOK(cipher_name) && SvPOK(cipher_name))){
        cipher = EVP_get_cipherbyname(SvPV_nolen(cipher_name));
        if(!cipher)
            croak("no cipher %s", SvPV_nolen(cipher_name));
    } else {
        cipher = EVP_get_cipherbyname("aes-256-cbc");
        if(!cipher)
            croak("no default cipher %s", "aes-256-cbc");
    }

    /* salt/pass/key SV valid check */
    if(salt != NULL && SvOK(salt) && SvPOK(salt))
        salt_ok = 1;
    if(pass != NULL && SvOK(pass) && SvPOK(pass))
        pass_ok = 1;
    if(key != NULL && SvOK(key) && SvPOK(key))
        key_ok = 1;

    if(salt_ok || pass_ok){
        if(salt_ok && SvCUR(salt) != 8)
            croak("salt needs to be 8 bytes, got %lu", SvCUR(salt));

        /* salt/pass */
        const EVP_MD *dgst = NULL;
        if(salt_digest != NULL && SvOK(salt_digest) && SvPOK(salt_digest)){
            dgst = EVP_get_digestbyname(SvPV_nolen(salt_digest));
            if(!dgst)
                croak("no %s digest for pass/salt hash %lu", SvPV_nolen(salt_digest), ERR_get_error());
        } else {
            dgst = EVP_get_digestbyname("sha256");
            if(!dgst)
                croak("no %s digest for pass/salt hash %lu", "sha256", ERR_get_error());
        }

        if(salt_ok)
            salt_ptr = SvPV_nolen(salt);
        if(pass_ok)
            pass_ptr = SvPV(pass, pass_size);

        if(!EVP_BytesToKey(cipher, dgst, salt_ptr, pass_ptr, pass_size, nr_rnds, (unsigned char *)&e_key, (unsigned char *)&e_iv))
            croak("bytes to key failed %lu", ERR_get_error());
        iv_ptr = (unsigned char *)&e_iv;
        key_ptr = (unsigned char *)&e_key;
    } else {
        /* key checks */
        if(!key_ok || SvCUR(key) != EVP_CIPHER_key_length(cipher)){
            croak("key must be %d bytes long", EVP_CIPHER_key_length(cipher));
        } else {
            key_ptr = SvPV_nolen(key);
        }

        /* double check and default the IV */
        if(iv != NULL && SvOK(iv) && SvPOK(iv)){
            if(SvCUR(iv) !=  EVP_CIPHER_iv_length(cipher))
                croak("iv key must be %d bytes long", EVP_CIPHER_iv_length(cipher));
            iv_ptr = SvPVx_nolen(iv);
        } else {
            iv_ptr = (unsigned char *)&e_iv;
        }
    }

    /* prepare the out SV */
    SvPVCLEAR(out_data);
    SvPOK_only(out_data);
    r_buf_ptr = SvGROW(out_data, in_size + EVP_CIPHER_block_size(cipher) + 1);

    /* start encrypting/decrypting */
    EVP_CIPHER_CTX *ctx = NULL;
    if(!(ctx = EVP_CIPHER_CTX_new()))
        croak("%lu", ERR_get_error());
    switch(ix){
        case 1:
            if(1 != EVP_EncryptInit_ex(ctx, cipher, NULL, key_ptr, iv_ptr))
                croak("%lu", ERR_get_error());
            if(1 != EVP_EncryptUpdate(ctx, r_buf_ptr, &t_len, SvPVX(in_data), in_size))
                croak("%lu", ERR_get_error());
            t_size = t_len;
            if(1 != EVP_EncryptFinal_ex(ctx, r_buf_ptr + t_len, &t_len))
                croak("%lu", ERR_get_error());
            t_size += t_len;
            break;
        case 2:
            if(1 != EVP_DecryptInit_ex(ctx, cipher, NULL, key_ptr, iv_ptr))
                croak("%lu", ERR_get_error());
            if(1 != EVP_DecryptUpdate(ctx, r_buf_ptr, &t_len, SvPVX(in_data), in_size))
                croak("%lu", ERR_get_error());
            t_size = t_len;
            if(1 != EVP_DecryptFinal_ex(ctx, r_buf_ptr + t_len, &t_len))
                croak("%lu", ERR_get_error());
            t_size += t_len;
            break;
        default:
            break;
    }
    EVP_CIPHER_CTX_free(ctx);

    r_buf_ptr[t_size] = '\0';
    SvCUR_set(out_data, t_size);
    SvPOK_only(out_data);
    SvSETMAGIC(out_data);

    XSRETURN_UV(t_size);

SV *
sha1sum (key)
    SV * key;
    PPCODE:
        dTHX;
        dSP;
        STRLEN         klen;
        unsigned char *kbuf;
        uint32_t_a4    sha_sum[20] __attribute__((aligned (8)));

        if(!SvOK(key))
            XSRETURN_UNDEF;

        kbuf = SvPVbyte(key, klen);
        SHA1(kbuf, klen, (unsigned char*)&sha_sum);
        ST(0) = sv_2mortal((SV *)newSVpvn((const unsigned char *)&sha_sum, 20));
        XSRETURN(1);

SV *
sha512sum (key)
    SV * key;
    PPCODE:
        dTHX;
        dSP;
        STRLEN         klen;
        unsigned char *kbuf;
        uint32_t_a4    sha_sum[SHA512_DIGEST_LENGTH] __attribute__((aligned (8)));

        if(!SvOK(key))
            XSRETURN_UNDEF;

        kbuf = SvPVbyte(key, klen);
        SHA512(kbuf, klen, (unsigned char*)&sha_sum);
        ST(0) = sv_2mortal((SV *)newSVpvn((const unsigned char *)&sha_sum, SHA512_DIGEST_LENGTH));
        XSRETURN(1);

SV *
md5sum (key)
    SV * key;
    PPCODE:
        dTHX;
        dSP;
        STRLEN         klen;
        unsigned char *kbuf;
        uint32_t_a4    sha_sum[16] __attribute__((aligned (8)));

        if(!SvOK(key))
            XSRETURN_UNDEF;

        kbuf = SvPVbyte(key, klen);
        MD5(kbuf, klen, (unsigned char*)&sha_sum);
        ST(0) = sv_2mortal((SV *)newSVpvn((const unsigned char *)&sha_sum, 16));
        XSRETURN(1);

