/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

namespace {

const EVP_MD* resolve_md(uint8_t digest_id) {
  switch (digest_id) {
    case 1:
      return EVP_sha1();
    case 2:
      return EVP_sha224();
    case 3:
      return EVP_sha256();
    case 4:
      return EVP_sha384();
    case 5:
      return EVP_sha512();
    default:
      return nullptr;
  }
}

bssl::UniquePtr<EVP_PKEY> load_pkcs8(const uint8_t* buf, size_t len) {
  if (!buf || len == 0) {
    return nullptr;
  }
  const uint8_t* p = buf;
  PKCS8_PRIV_KEY_INFO* p8 =
      d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(len));
  if (!p8 || p != buf + len) {
    PKCS8_PRIV_KEY_INFO_free(p8);
    ERR_clear_error();
    return nullptr;
  }
  bssl::UniquePtr<EVP_PKEY> pkey(EVP_PKCS82PKEY(p8));
  PKCS8_PRIV_KEY_INFO_free(p8);
  ERR_clear_error();
  return pkey;
}

bool apply_rsa_sign_padding(EVP_PKEY_CTX* pctx, int key_type, uint8_t padding_id) {
  if (key_type != EVP_PKEY_RSA) {
    return true;
  }
  if (padding_id == 1) {
    return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) == 1;
  }
  if (padding_id == 2) {
    return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 &&
           EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) == 1;
  }
  if (padding_id == 0) {
    return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_NO_PADDING) == 1;
  }
  return false;
}

}  // namespace

extern "C" bool yasvara_verify_x509_signature(
    const uint8_t* cert_buf, size_t cert_len,
    const uint8_t* issuer_buf, size_t issuer_len) {
  if (!cert_buf || cert_len == 0 || !issuer_buf || issuer_len == 0) {
    return false;
  }
  const uint8_t* cert_p = cert_buf;
  bssl::UniquePtr<X509> cert(d2i_X509(nullptr, &cert_p, static_cast<long>(cert_len)));
  if (!cert || cert_p != cert_buf + cert_len) {
    ERR_clear_error();
    return false;
  }
  const uint8_t* issuer_p = issuer_buf;
  bssl::UniquePtr<X509> issuer(d2i_X509(nullptr, &issuer_p, static_cast<long>(issuer_len)));
  if (!issuer || issuer_p != issuer_buf + issuer_len) {
    ERR_clear_error();
    return false;
  }
  EVP_PKEY* pubkey = X509_get0_pubkey(issuer.get());
  if (!pubkey) {
    ERR_clear_error();
    return false;
  }
  int ok = X509_verify(cert.get(), pubkey);
  ERR_clear_error();
  return ok == 1;
}

extern "C" ssize_t yasvara_sw_sign(
    const uint8_t* pkcs8, size_t pkcs8_len,
    uint8_t digest_id, uint8_t padding_id,
    const uint8_t* data, size_t data_len,
    uint8_t* out, size_t out_cap) {
  if (!out || out_cap == 0 || (!data && data_len > 0)) {
    return -1;
  }
  auto pkey = load_pkcs8(pkcs8, pkcs8_len);
  if (!pkey) {
    return -1;
  }
  const int key_type = EVP_PKEY_base_id(pkey.get());
  size_t out_len = out_cap;

  if (digest_id == 0) {
    bssl::UniquePtr<EVP_PKEY_CTX> pctx(EVP_PKEY_CTX_new(pkey.get(), nullptr));
    if (!pctx || EVP_PKEY_sign_init(pctx.get()) != 1 ||
        !apply_rsa_sign_padding(pctx.get(), key_type, padding_id) ||
        EVP_PKEY_sign(pctx.get(), out, &out_len, data, data_len) != 1) {
      ERR_clear_error();
      return -1;
    }
    return static_cast<ssize_t>(out_len);
  }

  const EVP_MD* md = resolve_md(digest_id);
  if (!md) {
    return -1;
  }
  bssl::UniquePtr<EVP_MD_CTX> mctx(EVP_MD_CTX_new());
  EVP_PKEY_CTX* pctx = nullptr;
  if (!mctx || EVP_DigestSignInit(mctx.get(), &pctx, md, nullptr, pkey.get()) != 1 ||
      !apply_rsa_sign_padding(pctx, key_type, padding_id) ||
      EVP_DigestSign(mctx.get(), out, &out_len, data, data_len) != 1) {
    ERR_clear_error();
    return -1;
  }
  return static_cast<ssize_t>(out_len);
}

extern "C" bool yasvara_sw_verify(
    const uint8_t* pkcs8, size_t pkcs8_len,
    uint8_t digest_id, uint8_t padding_id,
    const uint8_t* data, size_t data_len,
    const uint8_t* sig, size_t sig_len) {
  if (!sig || sig_len == 0 || (!data && data_len > 0)) {
    return false;
  }
  auto pkey = load_pkcs8(pkcs8, pkcs8_len);
  if (!pkey) {
    return false;
  }
  const int key_type = EVP_PKEY_base_id(pkey.get());

  if (digest_id == 0) {
    bssl::UniquePtr<EVP_PKEY_CTX> pctx(EVP_PKEY_CTX_new(pkey.get(), nullptr));
    if (!pctx || EVP_PKEY_verify_init(pctx.get()) != 1 ||
        !apply_rsa_sign_padding(pctx.get(), key_type, padding_id)) {
      ERR_clear_error();
      return false;
    }
    int ok = EVP_PKEY_verify(pctx.get(), sig, sig_len, data, data_len);
    ERR_clear_error();
    return ok == 1;
  }

  const EVP_MD* md = resolve_md(digest_id);
  if (!md) {
    return false;
  }
  bssl::UniquePtr<EVP_MD_CTX> mctx(EVP_MD_CTX_new());
  EVP_PKEY_CTX* pctx = nullptr;
  if (!mctx || EVP_DigestVerifyInit(mctx.get(), &pctx, md, nullptr, pkey.get()) != 1 ||
      !apply_rsa_sign_padding(pctx, key_type, padding_id)) {
    ERR_clear_error();
    return false;
  }
  int ok = EVP_DigestVerify(mctx.get(), sig, sig_len, data, data_len);
  ERR_clear_error();
  return ok == 1;
}

extern "C" ssize_t yasvara_sw_rsa_crypt(
    const uint8_t* pkcs8, size_t pkcs8_len,
    bool is_encrypt, uint8_t padding_id,
    uint8_t oaep_digest_id, uint8_t mgf1_digest_id,
    const uint8_t* data, size_t data_len,
    uint8_t* out, size_t out_cap) {
  if (!out || out_cap == 0 || !data || data_len == 0) {
    return -1;
  }
  auto pkey = load_pkcs8(pkcs8, pkcs8_len);
  if (!pkey || EVP_PKEY_base_id(pkey.get()) != EVP_PKEY_RSA) {
    return -1;
  }
  bssl::UniquePtr<EVP_PKEY_CTX> pctx(EVP_PKEY_CTX_new(pkey.get(), nullptr));
  if (!pctx) {
    return -1;
  }
  int init_ok = is_encrypt ? EVP_PKEY_encrypt_init(pctx.get())
                           : EVP_PKEY_decrypt_init(pctx.get());
  if (init_ok != 1) {
    ERR_clear_error();
    return -1;
  }
  if (padding_id == 0) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx.get(), RSA_NO_PADDING) != 1) {
      ERR_clear_error();
      return -1;
    }
  } else if (padding_id == 3) {
    if (EVP_PKEY_CTX_set_rsa_padding(pctx.get(), RSA_PKCS1_PADDING) != 1) {
      ERR_clear_error();
      return -1;
    }
  } else if (padding_id == 4) {
    const EVP_MD* oaep_md = resolve_md(oaep_digest_id);
    const EVP_MD* mgf1_md = resolve_md(mgf1_digest_id);
    if (!oaep_md || !mgf1_md ||
        EVP_PKEY_CTX_set_rsa_padding(pctx.get(), RSA_PKCS1_OAEP_PADDING) != 1 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(pctx.get(), oaep_md) != 1 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(pctx.get(), mgf1_md) != 1) {
      ERR_clear_error();
      return -1;
    }
  } else {
    return -1;
  }

  size_t out_len = out_cap;
  int ok = is_encrypt ? EVP_PKEY_encrypt(pctx.get(), out, &out_len, data, data_len)
                      : EVP_PKEY_decrypt(pctx.get(), out, &out_len, data, data_len);
  if (ok != 1) {
    ERR_clear_error();
    return -1;
  }
  return static_cast<ssize_t>(out_len);
}
