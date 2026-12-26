// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

//! Zero-overhead software-backed KeyMint fallback for devices with a broken hardware TEE.
//!
//! Never invoked on devices whose hardware KeyMint succeeds. Software keys are stored as
//! `SW_KEY_BLOB_MAGIC || pkcs8_der` inside Keystore2's own super-encrypted SQLite database,
//! so they persist across reboots with zero background daemons and zero idle RAM.

use log::info;

use yasvara_integrity_core::contract::{
    KEYMINT_VERSION_3, KEYMINT_VERSION_4, TAG_ATTESTATION_ID_BRAND, TAG_ATTESTATION_ID_DEVICE,
    TAG_ATTESTATION_ID_MANUFACTURER, TAG_ATTESTATION_ID_MODEL, TAG_ATTESTATION_ID_PRODUCT,
    TAG_BOOT_PATCHLEVEL, TAG_MODULE_HASH, TAG_OS_PATCHLEVEL, TAG_OS_VERSION, TAG_ROOT_OF_TRUST,
    TAG_VENDOR_PATCHLEVEL,
};
use yasvara_integrity_core::der::{context_tag, der_uint, tlv, PatchConfig};
use yasvara_integrity_core::digest::is_all_zero;
use yasvara_integrity_core::x509::{TbsCert, X509Cert, X509Extension, OID_ATTESTATION_EXT};

use crate::keybox::{KeyboxEntry, SigningKey};
use crate::ZeroizingBytes;

/// 8-byte prefix distinguishing Yasvara software-generated key blobs from hardware KeyMint blobs.
pub const SW_KEY_BLOB_MAGIC: &[u8; 8] = b"YVSWKEY1";

const MAX_CRYPTO_OUT_BYTES: usize = 1024;

// KeyMint ASN.1 AuthorizationList tags (not already in contract.rs)
const TAG_PURPOSE: u32 = 1;
const TAG_ALGORITHM: u32 = 2;
const TAG_KEY_SIZE: u32 = 3;
const TAG_DIGEST: u32 = 5;
const TAG_PADDING: u32 = 6;
const TAG_EC_CURVE: u32 = 10;
const TAG_RSA_PUBLIC_EXPONENT: u32 = 200;
const TAG_CREATION_DATETIME: u32 = 701;
const TAG_ORIGIN: u32 = 702;
const TAG_ATTESTATION_APP_ID: u32 = 709;

// KeyUsage X.509 extension OID (2.5.29.15)
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

extern "C" {
    fn yasvara_sw_sign(
        pkcs8: *const u8,
        pkcs8_len: usize,
        digest_id: u8,
        padding_id: u8,
        data: *const u8,
        data_len: usize,
        out: *mut u8,
        out_cap: usize,
    ) -> isize;

    fn yasvara_sw_verify(
        pkcs8: *const u8,
        pkcs8_len: usize,
        digest_id: u8,
        padding_id: u8,
        data: *const u8,
        data_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> bool;

    fn yasvara_sw_rsa_crypt(
        pkcs8: *const u8,
        pkcs8_len: usize,
        is_encrypt: bool,
        padding_id: u8,
        oaep_digest_id: u8,
        mgf1_digest_id: u8,
        data: *const u8,
        data_len: usize,
        out: *mut u8,
        out_cap: usize,
    ) -> isize;
}

/// Fast O(1) prefix check used by Keystore2 hot paths (`create_operation`, `delete_key`, GC).
#[inline]
pub fn is_software_key_blob(blob: &[u8]) -> bool {
    blob.starts_with(SW_KEY_BLOB_MAGIC)
}

pub fn encode_software_key_blob(pkcs8: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SW_KEY_BLOB_MAGIC.len() + pkcs8.len());
    out.extend_from_slice(SW_KEY_BLOB_MAGIC);
    out.extend_from_slice(pkcs8);
    out
}

pub fn decode_software_key_blob(blob: &[u8]) -> Option<&[u8]> {
    blob.strip_prefix(SW_KEY_BLOB_MAGIC).filter(|p| !p.is_empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SwDigest {
    None = 0,
    Sha1 = 1,
    Sha224 = 2,
    Sha256 = 3,
    Sha384 = 4,
    Sha512 = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SwPadding {
    None = 0,
    RsaPkcs1Sign = 1,
    RsaPss = 2,
    RsaPkcs1Encrypt = 3,
    RsaOaep = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwKeyAlgorithm {
    EcP256,
    EcP384,
    Rsa(i32),
}

pub struct SwKeySpec<'a> {
    pub algorithm: SwKeyAlgorithm,
    pub purposes: &'a [u32],
    pub digests: &'a [u32],
    pub paddings: &'a [u32],
    pub challenge: Option<&'a [u8]>,
    pub aaid: Option<&'a [u8]>,
    pub creation_ms: u64,
    pub security_level: u8,
    pub is_attest_key: bool,
}

pub struct SwGeneratedKey {
    pub key_blob: Vec<u8>,
    pub cert_chain: Vec<Vec<u8>>,
    pub sw_attest_key: Option<ZeroizingBytes>,
}

pub fn sw_sign(pkcs8: &[u8], digest: SwDigest, padding: SwPadding, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0u8; MAX_CRYPTO_OUT_BYTES];
    // SAFETY: all pointers reference valid Rust slices for the duration of the FFI call.
    let written = unsafe {
        yasvara_sw_sign(
            pkcs8.as_ptr(),
            pkcs8.len(),
            digest as u8,
            padding as u8,
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if written < 0 || (written as usize) > out.len() {
        return None;
    }
    out.truncate(written as usize);
    Some(out)
}

pub fn sw_verify(
    pkcs8: &[u8],
    digest: SwDigest,
    padding: SwPadding,
    data: &[u8],
    signature: &[u8],
) -> bool {
    if signature.is_empty() {
        return false;
    }
    // SAFETY: all pointers reference valid Rust slices for the duration of the FFI call.
    unsafe {
        yasvara_sw_verify(
            pkcs8.as_ptr(),
            pkcs8.len(),
            digest as u8,
            padding as u8,
            data.as_ptr(),
            data.len(),
            signature.as_ptr(),
            signature.len(),
        )
    }
}

pub fn sw_rsa_crypt(
    pkcs8: &[u8],
    is_encrypt: bool,
    padding: SwPadding,
    oaep_digest: SwDigest,
    mgf1_digest: SwDigest,
    data: &[u8],
) -> Option<Vec<u8>> {
    let mut out = vec![0u8; MAX_CRYPTO_OUT_BYTES];
    // SAFETY: all pointers reference valid Rust slices for the duration of the FFI call.
    let written = unsafe {
        yasvara_sw_rsa_crypt(
            pkcs8.as_ptr(),
            pkcs8.len(),
            is_encrypt,
            padding as u8,
            oaep_digest as u8,
            mgf1_digest as u8,
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if written < 0 || (written as usize) > out.len() {
        return None;
    }
    out.truncate(written as usize);
    Some(out)
}

/// Generates a fresh EC/RSA keypair in software and issues a valid X.509 v3 attestation chain
/// signed by either the caller's managed `ATTEST_KEY` issuer or the active keybox.
pub fn generate_software_attested_key(
    spec: &SwKeySpec<'_>,
    keybox: &KeyboxEntry,
    managed_issuer: Option<(&[u8], &SigningKey)>,
    config: &PatchConfig<'_>,
) -> Option<SwGeneratedKey> {
    let leaf_key = match spec.algorithm {
        SwKeyAlgorithm::EcP256 => SigningKey::generate_ec_p256(),
        SwKeyAlgorithm::EcP384 => SigningKey::generate_ec_p384(),
        SwKeyAlgorithm::Rsa(bits) => SigningKey::generate_rsa(bits)?,
    };
    let leaf_pkcs8 = leaf_key.to_pkcs8_der();
    let leaf_spki = leaf_key.to_spki_der();
    let subject_dn = cn_name("Android Keystore Key");
    let key_blob = encode_software_key_blob(&leaf_pkcs8);
    let sw_attest_key = if spec.is_attest_key { Some(leaf_pkcs8) } else { None };

    // Self-signed PURPOSE_ATTEST_KEY without an attestation challenge.
    if spec.challenge.is_none() && spec.is_attest_key && managed_issuer.is_none() {
        let exts = vec![key_usage_ext(true)];
        let leaf_der = sign_x509_cert(
            1,
            &subject_dn,
            &subject_dn,
            &leaf_spki,
            Some(exts),
            &leaf_key,
        );
        info!("YasvaraSwTee: generated software self-signed ATTEST_KEY");
        return Some(SwGeneratedKey {
            key_blob,
            cert_chain: vec![leaf_der],
            sw_attest_key,
        });
    }

    let challenge = spec.challenge?;
    let att_ext_der = build_key_description(spec, challenge, config);
    let exts = vec![
        key_usage_ext(spec.is_attest_key),
        X509Extension {
            oid: OID_ATTESTATION_EXT.to_vec(),
            critical: false,
            value: att_ext_der,
        },
    ];

    if let Some((attest_cert_der, issuer_signer)) = managed_issuer {
        let attest_cert = X509Cert::from_der(attest_cert_der).ok()?;
        let leaf_der = sign_x509_cert(
            1,
            &attest_cert.tbs.subject_tlv,
            &subject_dn,
            &leaf_spki,
            Some(exts),
            issuer_signer,
        );
        info!("YasvaraSwTee: generated software key attested by managed ATTEST_KEY");
        return Some(SwGeneratedKey {
            key_blob,
            cert_chain: vec![leaf_der],
            sw_attest_key,
        });
    }

    let want_ec = !matches!(spec.algorithm, SwKeyAlgorithm::Rsa(_));
    let (batch_signer, batch_chain) = keybox.signing_key_for(want_ec)?;
    let batch_cert = X509Cert::from_der(batch_chain.first()?).ok()?;
    let leaf_der = sign_x509_cert(
        1,
        &batch_cert.tbs.subject_tlv,
        &subject_dn,
        &leaf_spki,
        Some(exts),
        &batch_signer,
    );

    let mut cert_chain = Vec::with_capacity(1 + batch_chain.len());
    cert_chain.push(leaf_der);
    cert_chain.extend(batch_chain.iter().cloned());
    info!(
        "YasvaraSwTee: generated software key attested by keybox, chain={}",
        cert_chain.len()
    );
    Some(SwGeneratedKey { key_blob, cert_chain, sw_attest_key })
}

fn cn_name(cn: &str) -> Vec<u8> {
    let mut ava = tlv(&[0x06], &[0x55, 0x04, 0x03]); // OID 2.5.4.3 (CN)
    ava.extend_from_slice(&tlv(&[0x0c], cn.as_bytes())); // UTF8String
    tlv(&[0x30], &tlv(&[0x31], &tlv(&[0x30], &ava)))
}

fn validity_tlv() -> Vec<u8> {
    // 1970-01-01 .. 2049-12-31 matches AOSP KeyMint default validity range.
    let mut body = tlv(&[0x17], b"700101000000Z");
    body.extend_from_slice(&tlv(&[0x17], b"491231235959Z"));
    tlv(&[0x30], &body)
}

fn key_usage_ext(is_attest_key: bool) -> X509Extension {
    // digitalSignature (0x80) | keyEncipherment (0x20) or keyCertSign (0x04)
    let bits: u8 = if is_attest_key { 0x04 } else { 0xa0 };
    X509Extension {
        oid: OID_KEY_USAGE.to_vec(),
        critical: true,
        value: tlv(&[0x03], &[0x00, bits]),
    }
}

fn der_uint64(mut value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let mut buf = [0u8; 9];
    let mut i = buf.len();
    while value > 0 {
        i -= 1;
        buf[i] = (value & 0xff) as u8;
        value >>= 8;
    }
    if buf[i] & 0x80 != 0 {
        i -= 1;
        buf[i] = 0;
    }
    buf[i..].to_vec()
}

fn encode_int_set(tag_num: u32, values: &[u32]) -> Vec<u8> {
    let mut items: Vec<u32> = values.to_vec();
    items.sort_unstable();
    items.dedup();
    let mut set_body = Vec::new();
    for v in items {
        set_body.extend_from_slice(&tlv(&[0x02], &der_uint(v)));
    }
    tlv(&context_tag(tag_num), &tlv(&[0x31], &set_body))
}

fn build_key_description(
    spec: &SwKeySpec<'_>,
    challenge: &[u8],
    config: &PatchConfig<'_>,
) -> Vec<u8> {
    let mut sw = Vec::new();
    if spec.creation_ms > 0 {
        sw.extend_from_slice(&tlv(
            &context_tag(TAG_CREATION_DATETIME),
            &tlv(&[0x02], &der_uint64(spec.creation_ms)),
        ));
    }
    if let Some(aaid) = spec.aaid {
        if !aaid.is_empty() {
            sw.extend_from_slice(&tlv(
                &context_tag(TAG_ATTESTATION_APP_ID),
                &tlv(&[0x04], aaid),
            ));
        }
    }

    let mut hw = Vec::new();
    if !spec.purposes.is_empty() {
        hw.extend_from_slice(&encode_int_set(TAG_PURPOSE, spec.purposes));
    }
    let (alg_id, key_bits) = match spec.algorithm {
        SwKeyAlgorithm::EcP256 => (3u32, 256u32), // Algorithm::EC
        SwKeyAlgorithm::EcP384 => (3u32, 384u32),
        SwKeyAlgorithm::Rsa(bits) => (1u32, bits as u32), // Algorithm::RSA
    };
    hw.extend_from_slice(&tlv(&context_tag(TAG_ALGORITHM), &tlv(&[0x02], &der_uint(alg_id))));
    hw.extend_from_slice(&tlv(&context_tag(TAG_KEY_SIZE), &tlv(&[0x02], &der_uint(key_bits))));
    if !spec.digests.is_empty() {
        hw.extend_from_slice(&encode_int_set(TAG_DIGEST, spec.digests));
    }
    if !spec.paddings.is_empty() {
        hw.extend_from_slice(&encode_int_set(TAG_PADDING, spec.paddings));
    }
    match spec.algorithm {
        SwKeyAlgorithm::EcP256 => {
            hw.extend_from_slice(&tlv(&context_tag(TAG_EC_CURVE), &tlv(&[0x02], &der_uint(1))));
        }
        SwKeyAlgorithm::EcP384 => {
            hw.extend_from_slice(&tlv(&context_tag(TAG_EC_CURVE), &tlv(&[0x02], &der_uint(2))));
        }
        SwKeyAlgorithm::Rsa(_) => {
            hw.extend_from_slice(&tlv(
                &context_tag(TAG_RSA_PUBLIC_EXPONENT),
                &tlv(&[0x02], &der_uint(65537)),
            ));
        }
    }
    // origin = GENERATED (0)
    hw.extend_from_slice(&tlv(&context_tag(TAG_ORIGIN), &tlv(&[0x02], &der_uint(0))));

    // RootOfTrust: locked Verified(0) with canonical boot digest & boot key
    let boot_key = config.boot_key.unwrap_or(config.canonical_boot_digest);
    let mut rot_body = Vec::new();
    rot_body.extend_from_slice(&tlv(&[0x04], boot_key));
    rot_body.extend_from_slice(&[0x01, 0x01, 0xff]); // deviceLocked = TRUE
    rot_body.extend_from_slice(&[0x0a, 0x01, 0x00]); // verifiedBootState = Verified(0)
    rot_body.extend_from_slice(&tlv(&[0x04], config.canonical_boot_digest));
    hw.extend_from_slice(&tlv(&context_tag(TAG_ROOT_OF_TRUST), &tlv(&[0x30], &rot_body)));

    if let Some(os_ver) = config.os_version {
        hw.extend_from_slice(&tlv(&context_tag(TAG_OS_VERSION), &tlv(&[0x02], &der_uint(os_ver))));
    }
    if let Some(os_pl) = config.os_patchlevel {
        hw.extend_from_slice(&tlv(
            &context_tag(TAG_OS_PATCHLEVEL),
            &tlv(&[0x02], &der_uint(os_pl)),
        ));
    }
    if let Some(ids) = config.id_overrides {
        for (tag, val) in [
            (TAG_ATTESTATION_ID_BRAND, ids.brand.as_bytes()),
            (TAG_ATTESTATION_ID_DEVICE, ids.device.as_bytes()),
            (TAG_ATTESTATION_ID_PRODUCT, ids.product.as_bytes()),
            (TAG_ATTESTATION_ID_MANUFACTURER, ids.manufacturer.as_bytes()),
            (TAG_ATTESTATION_ID_MODEL, ids.model.as_bytes()),
        ] {
            if !val.is_empty() {
                hw.extend_from_slice(&tlv(&context_tag(tag), &tlv(&[0x04], val)));
            }
        }
    }
    if let Some(v_pl) = config.vendor_patchlevel {
        hw.extend_from_slice(&tlv(
            &context_tag(TAG_VENDOR_PATCHLEVEL),
            &tlv(&[0x02], &der_uint(v_pl)),
        ));
    }
    if let Some(b_pl) = config.boot_patchlevel {
        hw.extend_from_slice(&tlv(
            &context_tag(TAG_BOOT_PATCHLEVEL),
            &tlv(&[0x02], &der_uint(b_pl)),
        ));
    }
    let valid_module_hash = config.module_hash.filter(|h| h.len() == 32 && !is_all_zero(h));
    if let Some(mh) = valid_module_hash {
        hw.extend_from_slice(&tlv(&context_tag(TAG_MODULE_HASH), &tlv(&[0x04], mh)));
    }

    let km_version = if valid_module_hash.is_some() {
        KEYMINT_VERSION_4
    } else {
        KEYMINT_VERSION_3
    };
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(&[0x02], &der_uint(km_version))); // attestationVersion
    body.extend_from_slice(&[0x0a, 0x01, spec.security_level]);
    body.extend_from_slice(&tlv(&[0x02], &der_uint(km_version))); // keymasterVersion
    body.extend_from_slice(&[0x0a, 0x01, spec.security_level]);
    body.extend_from_slice(&tlv(&[0x04], challenge));
    body.extend_from_slice(&tlv(&[0x04], b"")); // uniqueId
    body.extend_from_slice(&tlv(&[0x30], &sw));
    body.extend_from_slice(&tlv(&[0x30], &hw));
    tlv(&[0x30], &body)
}

fn sign_x509_cert(
    serial: u32,
    issuer_dn: &[u8],
    subject_dn: &[u8],
    spki_der: &[u8],
    extensions: Option<Vec<X509Extension>>,
    signer: &SigningKey,
) -> Vec<u8> {
    let sig_alg_tlv = signer.sig_alg_tlv();
    let serial_bytes = der_uint(serial);
    let tbs = TbsCert {
        version_tlv: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]), // v3
        serial_tlv: tlv(&[0x02], &serial_bytes),
        serial_bytes,
        sig_alg_tlv: sig_alg_tlv.clone(),
        issuer_tlv: issuer_dn.to_vec(),
        validity_tlv: validity_tlv(),
        not_after_ms: 0,
        subject_tlv: subject_dn.to_vec(),
        spki_tlv: spki_der.to_vec(),
        issuer_uid_tlv: None,
        subject_uid_tlv: None,
        extensions,
    };
    let tbs_der = tbs.to_der();
    let sig_bytes = signer.sign(&tbs_der);
    X509Cert::encode_signed(&tbs_der, &sig_alg_tlv, &sig_bytes)
}
