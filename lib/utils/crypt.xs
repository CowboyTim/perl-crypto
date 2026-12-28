/* utils::crypt: digests, HMAC and AES-256-GCM on OpenSSL 3.5 LTS (see PLAN.md).
 * No CPAN module is used: the XS is the whole implementation. */
#define PERL_NO_GET_CONTEXT

#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

#include <string.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "utils::crypt needs OpenSSL 3.5 or newer (see PLAN.md)"
#endif
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

/* an incremental digest: the object behind utils::crypt::digest */
typedef struct {
    EVP_MD     *md;
    EVP_MD_CTX *ctx;
    int         done;                 /* 1 once the digest was taken */
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int  outl;
} utils_digest;

/* a digest by name, NULL when OpenSSL does not have it */
static EVP_MD *utils_fetch_md(const char *alg)
{
    ERR_clear_error();
    return EVP_MD_fetch(NULL, alg, NULL);
}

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

SV *
digest(alg, data)
    const char *alg
    SV *data
    PREINIT:
        STRLEN dl = 0;
        const unsigned char *dp;
        unsigned char *out;
        unsigned int ol = 0;
        EVP_MD *md;
    CODE:
        if(!SvOK(data))
            croak("digest needs data");
        dp = (const unsigned char *)SvPVbyte(data, dl);
        md = utils_fetch_md(alg);
        if(!md)
            croak("no digest %s in OpenSSL", alg);
        RETVAL = newSV(EVP_MAX_MD_SIZE + 1);
        SvPOK_only(RETVAL);
        out = (unsigned char *)SvPVX(RETVAL);
        if(EVP_Digest(dp, dl, out, &ol, md, NULL) != 1){
            EVP_MD_free(md);
            SvREFCNT_dec(RETVAL);
            croak("digest %s failed", alg);
        }
        EVP_MD_free(md);
        SvCUR_set(RETVAL, ol);
        out[ol] = '\0';
    OUTPUT:
        RETVAL

SV *
hmac(alg, key, data)
    const char *alg
    SV *key
    SV *data
    PREINIT:
        STRLEN kl = 0, dl = 0;
        const unsigned char *kp, *dp;
        unsigned char *out;
        size_t ol = 0;
        EVP_MAC *mac;
        EVP_MAC_CTX *ctx;
        OSSL_PARAM params[2];
    CODE:
        if(!SvOK(key) || !SvOK(data))
            croak("hmac needs a key and data");
        kp = (const unsigned char *)SvPVbyte(key, kl);
        dp = (const unsigned char *)SvPVbyte(data, dl);
        ERR_clear_error();
        mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
        if(!mac)
            croak("no HMAC in OpenSSL");
        ctx = EVP_MAC_CTX_new(mac);
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)alg, 0);
        params[1] = OSSL_PARAM_construct_end();
        RETVAL = newSV(EVP_MAX_MD_SIZE + 1);
        SvPOK_only(RETVAL);
        out = (unsigned char *)SvPVX(RETVAL);
        if(!ctx
            || EVP_MAC_init(ctx, kp, kl, params) != 1
            || EVP_MAC_update(ctx, dp, dl) != 1
            || EVP_MAC_final(ctx, out, &ol, EVP_MAX_MD_SIZE) != 1){
            if(ctx)
                EVP_MAC_CTX_free(ctx);
            EVP_MAC_free(mac);
            SvREFCNT_dec(RETVAL);
            croak("hmac %s failed (unknown digest %s?)", alg, alg);
        }
        EVP_MAC_CTX_free(ctx);
        EVP_MAC_free(mac);
        SvCUR_set(RETVAL, ol);
        out[ol] = '\0';
    OUTPUT:
        RETVAL

SV *
digest_init(alg)
    const char *alg
    PREINIT:
        utils_digest *d;
    CODE:
        Newxz(d, 1, utils_digest);
        d->md = utils_fetch_md(alg);
        if(!d->md){
            Safefree(d);
            croak("no digest %s in OpenSSL", alg);
        }
        d->ctx = EVP_MD_CTX_new();
        if(!d->ctx || EVP_DigestInit_ex(d->ctx, d->md, NULL) != 1){
            if(d->ctx)
                EVP_MD_CTX_free(d->ctx);
            EVP_MD_free(d->md);
            Safefree(d);
            croak("digest %s init failed", alg);
        }
        RETVAL = newSV(0);
        sv_setref_pv(RETVAL, "utils::crypt::digest", (void *)d);
    OUTPUT:
        RETVAL

MODULE = utils::crypt   PACKAGE = utils::crypt::digest

void
add(self, data)
    SV *self
    SV *data
    PREINIT:
        utils_digest *d;
        STRLEN dl = 0;
        const unsigned char *dp;
    CODE:
        d = INT2PTR(utils_digest *, SvIV(SvRV(self)));
        if(d->done)
            croak("digest already taken");
        if(!SvOK(data))
            croak("digest add needs data");
        dp = (const unsigned char *)SvPVbyte(data, dl);
        if(dl > 0 && EVP_DigestUpdate(d->ctx, dp, dl) != 1)
            croak("digest update failed");

void
_finish(self)
    SV *self
    PREINIT:
        utils_digest *d;
    PPCODE:
        d = INT2PTR(utils_digest *, SvIV(SvRV(self)));
        if(!d->done){
            if(EVP_DigestFinal_ex(d->ctx, d->out, &d->outl) != 1)
                croak("digest final failed");
            d->done = 1;
        }
        XPUSHs(sv_2mortal(newSVpvn((const char *)d->out, d->outl)));

void
DESTROY(self)
    SV *self
    PREINIT:
        utils_digest *d;
    CODE:
        if(!SvROK(self))
            XSRETURN_EMPTY;
        d = INT2PTR(utils_digest *, SvIV(SvRV(self)));
        if(d){
            if(d->ctx)
                EVP_MD_CTX_free(d->ctx);
            if(d->md)
                EVP_MD_free(d->md);
            Safefree(d);
            sv_setiv(SvRV(self), 0);
        }

MODULE = utils::crypt   PACKAGE = utils::crypt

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
