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
#include <openssl/rand.h>
#include <openssl/opensslv.h>

/* OpenSSL 3.5 LTS is the lowest supported (see PLAN.md) */
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "utils::crypt needs OpenSSL 3.5 or newer (headers: OPENSSL_VERSION_TEXT)"
#endif

typedef uint32_t uint32_t_a4 __attribute__ ((aligned(4)));

/* AES-256-GCM (NIST SP 800-38D): blob = nonce (12) . tag (16) . ciphertext.
 * The helpers return 1 on success, 0 on any OpenSSL error (no perl API here). */
#define GCM_NONCE_LEN 12
#define GCM_TAG_LEN   16
#define GCM_KEY_LEN   32

static int gcm_seal(const unsigned char *key, const unsigned char *iv,
                    const unsigned char *pt, int pl,
                    const unsigned char *aad, int al,
                    unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, fl = 0, ok = 0;
    if(!ctx)
        return 0;
    ERR_clear_error();
    ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)
        && (al == 0 || EVP_EncryptUpdate(ctx, NULL, &outl, aad, al))
        && EVP_EncryptUpdate(ctx, ct, &outl, pt, pl)
        && EVP_EncryptFinal_ex(ctx, ct + outl, &fl)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, GCM_TAG_LEN, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ok == 1;
}

static int gcm_open(const unsigned char *key, const unsigned char *iv,
                    const unsigned char *ct, int cl,
                    const unsigned char *aad, int al,
                    const unsigned char *tag, unsigned char *pt)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, fl = 0, ok = 0;
    if(!ctx)
        return 0;
    ERR_clear_error();
    ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)
        && (al == 0 || EVP_DecryptUpdate(ctx, NULL, &outl, aad, al))
        && EVP_DecryptUpdate(ctx, pt, &outl, ct, cl)
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, GCM_TAG_LEN, (void *)tag)
        && EVP_DecryptFinal_ex(ctx, pt + outl, &fl);
    EVP_CIPHER_CTX_free(ctx);
    return ok == 1;
}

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



SV *
aes_256_gcm_encrypt(key, plaintext, aad=NULL)
    SV *key
    SV *plaintext
    SV *aad
    PREINIT:
        STRLEN kl = 0, pl = 0, al = 0;
        unsigned char *kp, *pp, *ap = (unsigned char *)"";
        unsigned char nonce[GCM_NONCE_LEN];
        unsigned char *blob;
    CODE:
        if(!SvOK(key))
            croak("aes-256-gcm needs a key");
        kp = (unsigned char *)SvPVbyte(key, kl);
        if(kl != GCM_KEY_LEN)
            croak("aes-256-gcm key must be %d bytes, got %lu", GCM_KEY_LEN, (unsigned long)kl);
        pp = (unsigned char *)SvPVbyte(plaintext, pl);
        if(aad != NULL && SvOK(aad))
            ap = (unsigned char *)SvPVbyte(aad, al);
        /* a fresh random nonce for every message: never reuse one with the same key */
        if(RAND_bytes(nonce, GCM_NONCE_LEN) != 1)
            croak("aes-256-gcm: no random nonce");
        RETVAL = newSV(GCM_NONCE_LEN + GCM_TAG_LEN + pl + 1);
        SvPOK_only(RETVAL);
        blob = (unsigned char *)SvPVX(RETVAL);
        memcpy(blob, nonce, GCM_NONCE_LEN);
        if(!gcm_seal(kp, nonce, pp, (int)pl, ap, (int)al,
                     blob + GCM_NONCE_LEN + GCM_TAG_LEN, blob + GCM_NONCE_LEN)){
            SvREFCNT_dec(RETVAL);
            croak("aes-256-gcm encrypt failed");
        }
        SvCUR_set(RETVAL, GCM_NONCE_LEN + GCM_TAG_LEN + pl);
        blob[GCM_NONCE_LEN + GCM_TAG_LEN + pl] = '\0';
    OUTPUT:
        RETVAL

SV *
aes_256_gcm_decrypt(key, blob, aad=NULL)
    SV *key
    SV *blob
    SV *aad
    PREINIT:
        STRLEN kl = 0, bl = 0, al = 0;
        unsigned char *kp, *bp, *ap = (unsigned char *)"";
        unsigned char *pt;
        int cl;
    CODE:
        if(!SvOK(key))
            croak("aes-256-gcm needs a key");
        kp = (unsigned char *)SvPVbyte(key, kl);
        if(kl != GCM_KEY_LEN)
            croak("aes-256-gcm key must be %d bytes, got %lu", GCM_KEY_LEN, (unsigned long)kl);
        bp = (unsigned char *)SvPVbyte(blob, bl);
        if(bl < GCM_NONCE_LEN + GCM_TAG_LEN)
            croak("aes-256-gcm blob too short (%lu bytes)", (unsigned long)bl);
        if(aad != NULL && SvOK(aad))
            ap = (unsigned char *)SvPVbyte(aad, al);
        cl = (int)(bl - GCM_NONCE_LEN - GCM_TAG_LEN);
        RETVAL = newSV(cl + 1);
        SvPOK_only(RETVAL);
        pt = (unsigned char *)SvPVX(RETVAL);
        if(!gcm_open(kp, bp, bp + GCM_NONCE_LEN + GCM_TAG_LEN, cl, ap, (int)al,
                     bp + GCM_NONCE_LEN, pt)){
            SvREFCNT_dec(RETVAL);
            croak("aes-256-gcm: authentication failed (wrong key, aad or data)");
        }
        SvCUR_set(RETVAL, cl);
        pt[cl] = '\0';
    OUTPUT:
        RETVAL

void
aes_256_gcm_encrypt_iv(key, iv, plaintext, aad=NULL)
    SV *key
    SV *iv
    SV *plaintext
    SV *aad
    PREINIT:
        STRLEN kl = 0, il = 0, pl = 0, al = 0;
        unsigned char *kp, *ip, *pp, *ap = (unsigned char *)"";
        unsigned char *ct, tag[GCM_TAG_LEN];
        SV *ct_sv, *tag_sv;
    PPCODE:
        if(!SvOK(key))
            croak("aes-256-gcm needs a key");
        kp = (unsigned char *)SvPVbyte(key, kl);
        if(kl != GCM_KEY_LEN)
            croak("aes-256-gcm key must be %d bytes, got %lu", GCM_KEY_LEN, (unsigned long)kl);
        ip = (unsigned char *)SvPVbyte(iv, il);
        if(il != GCM_NONCE_LEN)
            croak("aes-256-gcm iv must be %d bytes, got %lu", GCM_NONCE_LEN, (unsigned long)il);
        pp = (unsigned char *)SvPVbyte(plaintext, pl);
        if(aad != NULL && SvOK(aad))
            ap = (unsigned char *)SvPVbyte(aad, al);
        ct_sv = newSV(pl + 1);
        SvPOK_only(ct_sv);
        ct = (unsigned char *)SvPVX(ct_sv);
        if(!gcm_seal(kp, ip, pp, (int)pl, ap, (int)al, ct, tag)){
            SvREFCNT_dec(ct_sv);
            croak("aes-256-gcm encrypt failed");
        }
        SvCUR_set(ct_sv, pl);
        ct[pl] = '\0';
        tag_sv = newSVpvn((const char *)tag, GCM_TAG_LEN);
        EXTEND(SP, 2);
        PUSHs(sv_2mortal(ct_sv));
        PUSHs(sv_2mortal(tag_sv));
