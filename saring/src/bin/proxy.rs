// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Native browser HTTPS filtering & anti-popunder scriptlet proxy (`saring_proxy`).
//!
//! Binds on `127.0.0.1:8443` and serves HTTP `CONNECT` + plain HTTP for managed browsers
//! configured by `YasvaraSaringService`:
//! 1. Blocks hosts matching `DENY | BLOCK | POPUP` in `saring_names.bin` before any TLS handshake.
//! 2. Fast-path raw TCP passthrough (zero MITM) for non-443, IP literals, banking/Google/CDN
//!    passthrough suffixes, and user-whitelisted sites in `/data/system/yasvara/saring/state`.
//! 3. Dynamic ECDSA P-256 leaf cert MITM (cached in RAM, local Root CA installed to Android
//!    user cert store `/data/misc/user/0/cacerts-added/<hash>.0`).
//! 4. Zero-buffer raw streaming for non-HTML responses (`video/*`, `audio/*`, `image/*`, etc.).
//! 5. Injects the Saring Anti-Popunder JS scriptlet into `text/html` `<head>` (CSP nonce-aware)
//!    to neutralize user-gesture click-hijack `window.open()`, synthetic `<a target="_blank">`,
//!    `<form target="_blank">`, and transparent video-player overlays.

use saring::{same_site, Names};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void, CString};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LISTEN_ADDR: &str = "127.0.0.1:8443";
const CA_DIR: &str = "/data/misc/net/saring_ca";
const CA_CERT_PATH: &str = "/data/misc/net/saring_ca/ca.pem";
const CA_KEY_PATH: &str = "/data/misc/net/saring_ca/ca.key";
const ANDROID_USER_CA_DIR: &str = "/data/misc/user/0/cacerts-added";
const NAMES_PRIMARY: &str = "/data/misc/net/saring_names.bin";
const NAMES_FALLBACK: &str = "/data/system/yasvara/saring/names.bin";
const STATE_PATH: &str = "/data/system/yasvara/saring/state";

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTML_BUFFER: usize = 4 * 1024 * 1024;
const MAX_CERT_CACHE: usize = 512;
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// Hosts that skip TLS MITM completely (zero-overhead raw TCP passthrough).
const PASSTHROUGH_SUFFIXES: &[&str] = &[
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "youtube.com",
    "youtu.be",
    "android.com",
    "github.com",
    "githubusercontent.com",
    "microsoft.com",
    "live.com",
    "office.com",
    "apple.com",
    "icloud.com",
    "whatsapp.com",
    "whatsapp.net",
    "telegram.org",
    "discord.com",
    "discordapp.com",
    "cloudflare.com",
    "challenges.cloudflare.com",
    "paypal.com",
    "stripe.com",
    "midtrans.com",
    "xendit.co",
    "bca.co.id",
    "klikbca.com",
    "bankmandiri.co.id",
    "bri.co.id",
    "bni.co.id",
    "bsi.co.id",
    "jago.com",
    "gopay.co.id",
    "ovo.id",
    "dana.id",
    "shopeepay.co.id",
    "tokopedia.com",
    "shopee.co.id",
];

/// Common popunder/click-hijack script path tokens blocked inside MITM HTTP requests.
const POPUP_PATH_PATTERNS: &[&str] = &[
    "/popunder",
    "popunder.js",
    "/pop.js",
    "/pu.js",
    "popads.net",
    "onclickads",
    "/aclib.js",
    "/under.js",
    "/popcash",
    "betteradsystem",
    "adsterra",
    "hilltopads",
    "monetag",
    "exoclick",
    "juicyads",
    "clickadu",
    "propellerads",
    "alwingulla",
    "highperformanceformat",
    "profitablegate",
    "effectivegate",
    "topcreativeformat",
    "/invoke.js",
];

/// Compact, hardened AdGuard-style anti-popunder JS scriptlet injected into `<head>` of HTML documents.
/// Neutralizes:
/// 1. `window.open()` (locked non-configurable) + same-site ad redirectors (`/go`, `/out`, `/pop`, etc.).
/// 2. Fresh `<iframe>` `contentWindow.open()` bypass (PopAds / Adsterra / HilltopAds / Monetag).
/// 3. Synthetic `a.click()` AND `a.dispatchEvent(new MouseEvent('click'))` + `form.submit()`/`requestSubmit()`.
/// 4. Transparent / high-z-index click-hijack overlays (including overlays containing 1x1 tracking pixels).
/// 5. Dynamically injected `<a target="_blank">` click-hijackers via `MutationObserver`.
const ANTI_POPUP_SCRIPT: &str = r#"(function(){if(window.__saringGuard)return;
var baseHost=function(h){h=(h||'').toLowerCase().replace(/^www\./,'');var p=h.split('.');if(p.length<=2)return h;var s=p[p.length-2];return(p[p.length-1].length===2&&/^(co|com|net|org|ac|go|gov|edu|or|web|my)$/.test(s)&&p.length>=3)?p.slice(-3).join('.'):p.slice(-2).join('.');};
var curSite=baseHost(location.hostname);
var isAdRedir=function(u){try{var p=new URL(u,location.href);return/\/(popunder|popads|popcash|onclick|adclick|trk|track|out|go|away|redir|redirect)(\/|\?|$)/i.test(p.pathname);}catch(e){return false;}};
var isSame=function(u){try{var p=new URL(u,location.href);if(p.protocol!=='http:'&&p.protocol!=='https:')return false;if(isAdRedir(u))return false;return baseHost(p.hostname)===curSite;}catch(e){return false;}};
var isTrustedAuth=function(u){try{var h=new URL(u,location.href).hostname.toLowerCase();return/(^|\.)(accounts\.google\.com|appleid\.apple\.com|login\.microsoftonline\.com|github\.com|oauth|sso\.|auth\.)/.test(h);}catch(e){return false;}};
var isBadScheme=function(u){return/^(intent|market|shopee|shopeeid|lazada|tokopedia|blibli|tiktok|snssdk\d*|gojek|grab|dana|ovo):/i.test(String(u||'').trim());};
var isAllowedPopup=function(u){var s=u==null?'':String(u).trim();if(!s||s==='about:blank'||/^javascript:/i.test(s)||isBadScheme(s))return false;return isSame(s)||isTrustedAuth(s);};
var fakeWin=function(){return{closed:false,focus:function(){},blur:function(){},close:function(){this.closed=true;},postMessage:function(){},document:{write:function(){},writeln:function(){},open:function(){},close:function(){}},location:{href:'',replace:function(){},assign:function(){}}};};
var patchWin=function(w){try{if(!w||w.__saringGuard)return;w.__saringGuard=1;var oOpen=w.open;var guardedOpen=function(u){if(!isAllowedPopup(u))return fakeWin();return oOpen.apply(this,arguments);};try{Object.defineProperty(w,'open',{configurable:false,writable:false,value:guardedOpen});}catch(e){try{w.open=guardedOpen;}catch(e2){}}}catch(e){}};
patchWin(window);
try{var cwDesc=Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype,'contentWindow');if(cwDesc&&cwDesc.get){Object.defineProperty(HTMLIFrameElement.prototype,'contentWindow',{configurable:true,get:function(){var cw=cwDesc.get.call(this);patchWin(cw);return cw;}});}}catch(e){}
var origAClick=HTMLAnchorElement.prototype.click;
HTMLAnchorElement.prototype.click=function(){try{var h=this.getAttribute('href')||'';var t=(this.getAttribute('target')||'').toLowerCase();if(isBadScheme(h)||((t==='_blank'||t==='_new'||!this.isConnected)&&h&&!isAllowedPopup(h)))return;}catch(e){}return origAClick.apply(this,arguments);};
var origDispatch=EventTarget.prototype.dispatchEvent;
EventTarget.prototype.dispatchEvent=function(ev){try{if(ev&&ev.type==='click'&&(this instanceof HTMLAnchorElement||this instanceof HTMLAreaElement)){var h=this.getAttribute('href')||'';var t=(this.getAttribute('target')||'').toLowerCase();if(isBadScheme(h)||((t==='_blank'||t==='_new'||!this.isConnected)&&h&&!isAllowedPopup(h)))return false;}}catch(e){}return origDispatch.apply(this,arguments);};
var origFormSubmit=HTMLFormElement.prototype.submit;
HTMLFormElement.prototype.submit=function(){try{var a=this.getAttribute('action')||'';var t=(this.getAttribute('target')||'').toLowerCase();if(isBadScheme(a)||((t==='_blank'||t==='_new')&&a&&!isAllowedPopup(a)))return;}catch(e){}return origFormSubmit.apply(this,arguments);};
if(HTMLFormElement.prototype.requestSubmit){var origReqSubmit=HTMLFormElement.prototype.requestSubmit;HTMLFormElement.prototype.requestSubmit=function(){try{var a=this.getAttribute('action')||'';var t=(this.getAttribute('target')||'').toLowerCase();if(isBadScheme(a)||((t==='_blank'||t==='_new')&&a&&!isAllowedPopup(a)))return;}catch(e){}return origReqSubmit.apply(this,arguments);};}
var isOverlay=function(el){try{if(!el||el===document.body||el===document.documentElement)return false;var tag=el.tagName;if(tag==='VIDEO'||tag==='AUDIO'||tag==='BUTTON'||tag==='INPUT'||tag==='SELECT'||tag==='TEXTAREA')return false;var cs=getComputedStyle(el);var pos=cs.position;if(pos!=='fixed'&&pos!=='absolute')return false;var r=el.getBoundingClientRect();var area=r.width*r.height;var vp=window.innerWidth*window.innerHeight;if(vp<=0||area<vp*0.15)return false;var z=parseInt(cs.zIndex,10)||0;var op=parseFloat(cs.opacity);var bg=cs.backgroundColor;var isTrans=(op<0.15||bg==='rgba(0, 0, 0, 0)'||bg==='transparent');var txt=(el.innerText||'').trim();var realCtrl=el.querySelector&&el.querySelector('video,button,input,select,textarea');if(realCtrl)return false;var imgs=el.querySelectorAll?el.querySelectorAll('img'):[];var hasRealImg=false;for(var i=0;i<imgs.length;i++){var ir=imgs[i].getBoundingClientRect();if(ir.width>48&&ir.height>48){hasRealImg=true;break;}}if(!hasRealImg&&((!txt&&isTrans)||(z>=9999&&isTrans)||(op<0.05)))return true;}catch(e){}return false;};
var killEl=function(el){try{el.style.setProperty('pointer-events','none','important');el.style.setProperty('display','none','important');el.remove();}catch(e){}};
var checkBadAnchor=function(a){try{if(!a)return false;var h=a.getAttribute('href')||'';if(!h)return false;if(isBadScheme(h))return true;if(isAllowedPopup(h))return false;var t=(a.getAttribute('target')||'').toLowerCase();if(t!=='_blank'&&t!=='_new')return false;if(isOverlay(a))return true;if(a.__saringTs&&(Date.now()-a.__saringTs)<1200)return true;var cs=getComputedStyle(a);if(parseFloat(cs.opacity)<0.15||parseInt(cs.zIndex,10)>=9999)return true;var txt=(a.innerText||'').trim();var hasBigImg=false;var imgs=a.querySelectorAll?a.querySelectorAll('img'):[];for(var i=0;i<imgs.length;i++){var ir=imgs[i].getBoundingClientRect();if(ir.width>40&&ir.height>40){hasBigImg=true;break;}}if(!txt&&!hasBigImg)return true;return false;}catch(e){return false;}};
var guardEv=function(ev){try{var el=ev.target;if(isOverlay(el)){ev.preventDefault();ev.stopImmediatePropagation();killEl(el);return;}var a=el&&el.closest?el.closest('a[href],area[href]'):null;if(checkBadAnchor(a)){ev.preventDefault();ev.stopImmediatePropagation();killEl(a);return;}}catch(e){}};
['click','auxclick','pointerdown','touchstart','mousedown'].forEach(function(t){window.addEventListener(t,guardEv,true);});
try{var mo=new MutationObserver(function(muts){var now=Date.now();for(var i=0;i<muts.length;i++){var add=muts[i].addedNodes;for(var j=0;j<add.length;j++){var n=add[j];if(n&&n.nodeType===1){if(n.tagName==='A')n.__saringTs=now;if(isOverlay(n)){var z=parseInt(getComputedStyle(n).zIndex,10)||0;if(z>=9999)killEl(n);}if(n.querySelectorAll){var as=n.querySelectorAll('a[target="_blank"],a[target="_new"]');for(var k=0;k<as.length;k++)as[k].__saringTs=now;}}}}});mo.observe(document.documentElement,{childList:true,subtree:true});}catch(e){}
})();"#;

// ---------------------------------------------------------------------------
// BoringSSL & zlib FFI
// ---------------------------------------------------------------------------

const NID_KEY_USAGE: c_int = 83;
const NID_SUBJECT_ALT_NAME: c_int = 85;
const NID_BASIC_CONSTRAINTS: c_int = 87;
const NID_EXT_KEY_USAGE: c_int = 126;
const NID_X9_62_PRIME256V1: c_int = 415;
const MBSTRING_ASC: c_int = 0x1001;
const TLS1_2_VERSION: u16 = 0x0303;
const SSL_TLSEXT_ERR_OK: c_int = 0;
const SSL_TLSEXT_ERR_NOACK: c_int = 3;

#[repr(C)]
struct SSL_CTX {
    _unused: [u8; 0],
}
#[repr(C)]
struct SSL {
    _unused: [u8; 0],
}
#[repr(C)]
struct SSL_METHOD {
    _unused: [u8; 0],
}
#[repr(C)]
struct X509 {
    _unused: [u8; 0],
}
#[repr(C)]
struct X509_NAME {
    _unused: [u8; 0],
}
#[repr(C)]
struct X509_EXTENSION {
    _unused: [u8; 0],
}
#[repr(C)]
struct ASN1_INTEGER {
    _unused: [u8; 0],
}
#[repr(C)]
struct ASN1_TIME {
    _unused: [u8; 0],
}
#[repr(C)]
struct EVP_PKEY {
    _unused: [u8; 0],
}
#[repr(C)]
struct EVP_MD {
    _unused: [u8; 0],
}
#[repr(C)]
struct EC_KEY {
    _unused: [u8; 0],
}
#[repr(C)]
struct BIO {
    _unused: [u8; 0],
}

type AlpnSelectCb = unsafe extern "C" fn(
    ssl: *mut SSL,
    out: *mut *const u8,
    outlen: *mut u8,
    in_buf: *const u8,
    inlen: c_uint,
    arg: *mut c_void,
) -> c_int;

#[link(name = "ssl")]
unsafe extern "C" {
    fn TLS_server_method() -> *const SSL_METHOD;
    fn TLS_client_method() -> *const SSL_METHOD;
    fn SSL_CTX_new(method: *const SSL_METHOD) -> *mut SSL_CTX;
    fn SSL_CTX_set_min_proto_version(ctx: *mut SSL_CTX, version: u16) -> c_int;
    fn SSL_CTX_set_default_verify_paths(ctx: *mut SSL_CTX) -> c_int;
    fn SSL_CTX_set_alpn_select_cb(ctx: *mut SSL_CTX, cb: AlpnSelectCb, arg: *mut c_void);
    fn SSL_new(ctx: *mut SSL_CTX) -> *mut SSL;
    fn SSL_free(ssl: *mut SSL);
    fn SSL_set_fd(ssl: *mut SSL, fd: c_int) -> c_int;
    fn SSL_use_certificate(ssl: *mut SSL, x: *mut X509) -> c_int;
    fn SSL_use_PrivateKey(ssl: *mut SSL, pkey: *mut EVP_PKEY) -> c_int;
    fn SSL_set_tlsext_host_name(ssl: *mut SSL, name: *const c_char) -> c_int;
    fn SSL_set_alpn_protos(ssl: *mut SSL, protos: *const u8, protos_len: c_uint) -> c_int;
    fn SSL_accept(ssl: *mut SSL) -> c_int;
    fn SSL_connect(ssl: *mut SSL) -> c_int;
    fn SSL_read(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int;
    fn SSL_write(ssl: *mut SSL, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_pending(ssl: *const SSL) -> c_int;
    fn SSL_get_error(ssl: *const SSL, ret: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut SSL) -> c_int;
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;

unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

#[link(name = "crypto")]
unsafe extern "C" {
    fn EC_KEY_new_by_curve_name(nid: c_int) -> *mut EC_KEY;
    fn EC_KEY_generate_key(key: *mut EC_KEY) -> c_int;
    fn EC_KEY_free(key: *mut EC_KEY);
    fn EVP_PKEY_new() -> *mut EVP_PKEY;
    fn EVP_PKEY_assign_EC_KEY(pkey: *mut EVP_PKEY, key: *mut EC_KEY) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    fn EVP_sha256() -> *const EVP_MD;
    fn X509_new() -> *mut X509;
    fn X509_free(x: *mut X509);
    fn X509_up_ref(x: *mut X509) -> c_int;
    fn X509_set_version(x: *mut X509, version: c_long) -> c_int;
    fn X509_get_serialNumber(x: *mut X509) -> *mut ASN1_INTEGER;
    fn ASN1_INTEGER_set_uint64(a: *mut ASN1_INTEGER, v: u64) -> c_int;
    fn X509_getm_notBefore(x: *const X509) -> *mut ASN1_TIME;
    fn X509_getm_notAfter(x: *const X509) -> *mut ASN1_TIME;
    fn X509_gmtime_adj(s: *mut ASN1_TIME, adj: c_long) -> *mut ASN1_TIME;
    fn X509_get_subject_name(x: *const X509) -> *mut X509_NAME;
    fn X509_NAME_add_entry_by_txt(
        name: *mut X509_NAME,
        field: *const c_char,
        type_: c_int,
        bytes: *const c_uchar,
        len: c_int,
        loc: c_int,
        set: c_int,
    ) -> c_int;
    fn X509_set_issuer_name(x: *mut X509, name: *mut X509_NAME) -> c_int;
    fn X509_set_pubkey(x: *mut X509, pkey: *mut EVP_PKEY) -> c_int;
    fn X509_sign(x: *mut X509, pkey: *mut EVP_PKEY, md: *const EVP_MD) -> c_int;
    fn X509V3_EXT_nconf_nid(
        conf: *mut c_void,
        ctx: *mut c_void,
        ext_nid: c_int,
        value: *const c_char,
    ) -> *mut X509_EXTENSION;
    fn X509_add_ext(x: *mut X509, ex: *const X509_EXTENSION, loc: c_int) -> c_int;
    fn X509_EXTENSION_free(ex: *mut X509_EXTENSION);
    fn X509_subject_name_hash_old(x: *const X509) -> u32;
    fn BIO_new_file(filename: *const c_char, mode: *const c_char) -> *mut BIO;
    fn BIO_free(a: *mut BIO) -> c_int;
    fn PEM_write_bio_X509(bp: *mut BIO, x: *mut X509) -> c_int;
    fn PEM_write_bio_PrivateKey(
        bp: *mut BIO,
        x: *mut EVP_PKEY,
        enc: *const c_void,
        kstr: *const c_char,
        klen: c_int,
        cb: *const c_void,
        u: *mut c_void,
    ) -> c_int;
    fn PEM_read_bio_X509(bp: *mut BIO, x: *mut *mut X509, cb: *const c_void, u: *mut c_void) -> *mut X509;
    fn PEM_read_bio_PrivateKey(
        bp: *mut BIO,
        x: *mut *mut EVP_PKEY,
        cb: *const c_void,
        u: *mut c_void,
    ) -> *mut EVP_PKEY;
}

#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: c_uint,
    total_in: c_ulong,
    next_out: *mut u8,
    avail_out: c_uint,
    total_out: c_ulong,
    msg: *const c_char,
    state: *mut c_void,
    zalloc: *mut c_void,
    zfree: *mut c_void,
    opaque: *mut c_void,
    data_type: c_int,
    adler: c_ulong,
    reserved: c_ulong,
}

#[link(name = "z")]
unsafe extern "C" {
    fn inflateInit2_(
        strm: *mut ZStream,
        window_bits: c_int,
        version: *const c_char,
        stream_size: c_int,
    ) -> c_int;
    fn inflate(strm: *mut ZStream, flush: c_int) -> c_int;
    fn inflateEnd(strm: *mut ZStream) -> c_int;
}

#[repr(C)]
struct BrotliDecoderState {
    _unused: [u8; 0],
}

unsafe extern "C" {
    fn BrotliDecoderCreateInstance(
        alloc_func: *const c_void,
        free_func: *const c_void,
        opaque: *mut c_void,
    ) -> *mut BrotliDecoderState;
    fn BrotliDecoderDestroyInstance(state: *mut BrotliDecoderState);
    fn BrotliDecoderDecompressStream(
        state: *mut BrotliDecoderState,
        available_in: *mut usize,
        next_in: *mut *const u8,
        available_out: *mut usize,
        next_out: *mut *mut u8,
        total_out: *mut usize,
    ) -> c_int;
}

const BROTLI_RESULT_SUCCESS: c_int = 1;
const BROTLI_RESULT_NEEDS_MORE_OUTPUT: c_int = 3;

const Z_OK: c_int = 0;
const Z_STREAM_END: c_int = 1;
const Z_NO_FLUSH: c_int = 0;

unsafe extern "C" fn alpn_select_http11(
    _ssl: *mut SSL,
    out: *mut *const u8,
    outlen: *mut u8,
    in_buf: *const u8,
    inlen: c_uint,
    _arg: *mut c_void,
) -> c_int {
    static HTTP11: &[u8] = b"http/1.1";
    let mut i = 0usize;
    let total = inlen as usize;
    while i < total {
        let len = unsafe { *in_buf.add(i) } as usize;
        i += 1;
        if i + len > total {
            break;
        }
        let slice = unsafe { std::slice::from_raw_parts(in_buf.add(i), len) };
        if slice == HTTP11 {
            unsafe {
                *out = HTTP11.as_ptr();
                *outlen = HTTP11.len() as u8;
            }
            return SSL_TLSEXT_ERR_OK;
        }
        i += len;
    }
    SSL_TLSEXT_ERR_NOACK
}

// ---------------------------------------------------------------------------
// Local Root CA & Dynamic Leaf Certificate Cache
// ---------------------------------------------------------------------------

struct CertAuthority {
    ca_cert: *mut X509,
    ca_key: *mut EVP_PKEY,
    leaf_key: *mut EVP_PKEY,
    server_ctx: *mut SSL_CTX,
    client_ctx: *mut SSL_CTX,
    serial: AtomicU64,
    cache: Mutex<HashMap<String, *mut X509>>,
}

unsafe impl Send for CertAuthority {}
unsafe impl Sync for CertAuthority {}

fn gen_ec_key() -> Option<*mut EVP_PKEY> {
    unsafe {
        let ec = EC_KEY_new_by_curve_name(NID_X9_62_PRIME256V1);
        if ec.is_null() {
            return None;
        }
        if EC_KEY_generate_key(ec) != 1 {
            EC_KEY_free(ec);
            return None;
        }
        let pkey = EVP_PKEY_new();
        if pkey.is_null() {
            EC_KEY_free(ec);
            return None;
        }
        if EVP_PKEY_assign_EC_KEY(pkey, ec) != 1 {
            EC_KEY_free(ec);
            EVP_PKEY_free(pkey);
            return None;
        }
        Some(pkey)
    }
}

fn add_x509_ext(cert: *mut X509, nid: c_int, val: &str) -> bool {
    let Ok(cval) = CString::new(val) else {
        return false;
    };
    unsafe {
        let ext = X509V3_EXT_nconf_nid(ptr::null_mut(), ptr::null_mut(), nid, cval.as_ptr());
        if ext.is_null() {
            return false;
        }
        let ok = X509_add_ext(cert, ext, -1) == 1;
        X509_EXTENSION_free(ext);
        ok
    }
}

fn add_x509_name_entry(name: *mut X509_NAME, field: &str, val: &str) -> bool {
    let Ok(cf) = CString::new(field) else {
        return false;
    };
    unsafe {
        X509_NAME_add_entry_by_txt(
            name,
            cf.as_ptr(),
            MBSTRING_ASC,
            val.as_ptr(),
            val.len() as c_int,
            -1,
            0,
        ) == 1
    }
}

fn create_root_ca() -> Option<(*mut X509, *mut EVP_PKEY)> {
    let pkey = gen_ec_key()?;
    unsafe {
        let cert = X509_new();
        if cert.is_null() {
            EVP_PKEY_free(pkey);
            return None;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000);
        X509_set_version(cert, 2); // X509v3
        ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), (now_secs << 16) | 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -86_400);
        X509_gmtime_adj(X509_getm_notAfter(cert), 10 * 365 * 86_400);

        let subj = X509_get_subject_name(cert);
        add_x509_name_entry(subj, "O", "Yasvara OS");
        add_x509_name_entry(subj, "CN", "Yasvara Saring Local CA");
        X509_set_issuer_name(cert, subj);
        X509_set_pubkey(cert, pkey);
        add_x509_ext(cert, NID_BASIC_CONSTRAINTS, "critical,CA:TRUE");
        add_x509_ext(cert, NID_KEY_USAGE, "critical,keyCertSign,cRLSign");

        if X509_sign(cert, pkey, EVP_sha256()) == 0 {
            X509_free(cert);
            EVP_PKEY_free(pkey);
            return None;
        }
        Some((cert, pkey))
    }
}

fn save_ca(cert: *mut X509, key: *mut EVP_PKEY) -> bool {
    let _ = fs::create_dir_all(CA_DIR);
    let Ok(c_cert) = CString::new(CA_CERT_PATH) else {
        return false;
    };
    let Ok(c_key) = CString::new(CA_KEY_PATH) else {
        return false;
    };
    let Ok(w_mode) = CString::new("wb") else {
        return false;
    };
    unsafe {
        let bio_c = BIO_new_file(c_cert.as_ptr(), w_mode.as_ptr());
        if bio_c.is_null() {
            return false;
        }
        let ok_c = PEM_write_bio_X509(bio_c, cert) == 1;
        BIO_free(bio_c);

        let bio_k = BIO_new_file(c_key.as_ptr(), w_mode.as_ptr());
        if bio_k.is_null() {
            return false;
        }
        let ok_k = PEM_write_bio_PrivateKey(
            bio_k,
            key,
            ptr::null(),
            ptr::null(),
            0,
            ptr::null(),
            ptr::null_mut(),
        ) == 1;
        BIO_free(bio_k);
        let _ = fs::set_permissions(CA_DIR, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(CA_CERT_PATH, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(CA_KEY_PATH, fs::Permissions::from_mode(0o600));
        ok_c && ok_k
    }
}

fn load_ca() -> Option<(*mut X509, *mut EVP_PKEY)> {
    if !Path::new(CA_CERT_PATH).is_file() || !Path::new(CA_KEY_PATH).is_file() {
        return None;
    }
    let c_cert = CString::new(CA_CERT_PATH).ok()?;
    let c_key = CString::new(CA_KEY_PATH).ok()?;
    let r_mode = CString::new("rb").ok()?;
    unsafe {
        let bio_c = BIO_new_file(c_cert.as_ptr(), r_mode.as_ptr());
        if bio_c.is_null() {
            return None;
        }
        let cert = PEM_read_bio_X509(bio_c, ptr::null_mut(), ptr::null(), ptr::null_mut());
        BIO_free(bio_c);
        if cert.is_null() {
            return None;
        }

        let bio_k = BIO_new_file(c_key.as_ptr(), r_mode.as_ptr());
        if bio_k.is_null() {
            X509_free(cert);
            return None;
        }
        let key = PEM_read_bio_PrivateKey(bio_k, ptr::null_mut(), ptr::null(), ptr::null_mut());
        BIO_free(bio_k);
        if key.is_null() {
            X509_free(cert);
            return None;
        }
        Some((cert, key))
    }
}

fn install_android_user_ca(cert: *mut X509) {
    let hash = unsafe { X509_subject_name_hash_old(cert) };
    let target = format!("{ANDROID_USER_CA_DIR}/{hash:08x}.0");
    let _ = fs::create_dir_all(ANDROID_USER_CA_DIR);
    let _ = fs::set_permissions(ANDROID_USER_CA_DIR, fs::Permissions::from_mode(0o755));
    if let Ok(pem) = fs::read(CA_CERT_PATH) {
        if fs::write(&target, &pem).is_ok() {
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o644));
            let _ = Command::new("/system/bin/chown")
                .args(["1000:1000", ANDROID_USER_CA_DIR, &target])
                .status();
            let _ = Command::new("/system/bin/restorecon")
                .args(["-R", ANDROID_USER_CA_DIR])
                .status();
            eprintln!("saring_proxy: CA installed at {target}");
        }
    }
}

impl CertAuthority {
    fn init() -> Option<Self> {
        let (ca_cert, ca_key) = match load_ca() {
            Some(pair) => pair,
            None => {
                let (c, k) = create_root_ca()?;
                if !save_ca(c, k) {
                    eprintln!("saring_proxy: warning: failed saving CA to {CA_DIR}");
                }
                (c, k)
            }
        };
        // Ensure CA directory & key permissions are always locked down even for pre-existing files.
        let _ = fs::set_permissions(CA_DIR, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(CA_CERT_PATH, fs::Permissions::from_mode(0o644));
        let _ = fs::set_permissions(CA_KEY_PATH, fs::Permissions::from_mode(0o600));
        install_android_user_ca(ca_cert);

        let leaf_key = gen_ec_key()?;
        unsafe {
            let server_ctx = SSL_CTX_new(TLS_server_method());
            let client_ctx = SSL_CTX_new(TLS_client_method());
            if server_ctx.is_null() || client_ctx.is_null() {
                return None;
            }
            SSL_CTX_set_min_proto_version(server_ctx, TLS1_2_VERSION);
            SSL_CTX_set_alpn_select_cb(server_ctx, alpn_select_http11, ptr::null_mut());
            SSL_CTX_set_min_proto_version(client_ctx, TLS1_2_VERSION);
            SSL_CTX_set_default_verify_paths(client_ctx);

            let seed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            Some(Self {
                ca_cert,
                ca_key,
                leaf_key,
                server_ctx,
                client_ctx,
                serial: AtomicU64::new((seed << 16) | 10),
                cache: Mutex::new(HashMap::with_capacity(64)),
            })
        }
    }

    /// Returns a ref-counted (`X509_up_ref`) leaf certificate for `host`.
    fn leaf_for(&self, host: &str) -> Option<*mut X509> {
        let key = host.to_ascii_lowercase();
        {
            let guard = self.cache.lock().ok()?;
            if let Some(&cert) = guard.get(&key) {
                unsafe { X509_up_ref(cert) };
                return Some(cert);
            }
        }
        let cert = self.sign_leaf(&key)?;
        let mut guard = self.cache.lock().ok()?;
        if guard.len() >= MAX_CERT_CACHE {
            // Simple bounded eviction: clear half to avoid unbounded memory growth.
            let drop_keys: Vec<String> = guard.keys().take(MAX_CERT_CACHE / 2).cloned().collect();
            for k in drop_keys {
                if let Some(old) = guard.remove(&k) {
                    unsafe { X509_free(old) };
                }
            }
        }
        unsafe { X509_up_ref(cert) };
        guard.insert(key, cert);
        Some(cert)
    }

    fn sign_leaf(&self, host: &str) -> Option<*mut X509> {
        unsafe {
            let cert = X509_new();
            if cert.is_null() {
                return None;
            }
            let serial = self.serial.fetch_add(1, Ordering::Relaxed);
            X509_set_version(cert, 2);
            ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), serial);
            X509_gmtime_adj(X509_getm_notBefore(cert), -86_400);
            X509_gmtime_adj(X509_getm_notAfter(cert), 30 * 86_400);

            let subj = X509_get_subject_name(cert);
            add_x509_name_entry(subj, "CN", host);
            X509_set_issuer_name(cert, X509_get_subject_name(self.ca_cert));
            X509_set_pubkey(cert, self.leaf_key);

            add_x509_ext(cert, NID_BASIC_CONSTRAINTS, "critical,CA:FALSE");
            add_x509_ext(cert, NID_KEY_USAGE, "critical,digitalSignature");
            add_x509_ext(cert, NID_EXT_KEY_USAGE, "serverAuth");
            let san = format!("DNS:{host}");
            add_x509_ext(cert, NID_SUBJECT_ALT_NAME, &san);

            if X509_sign(cert, self.ca_key, EVP_sha256()) == 0 {
                X509_free(cert);
                return None;
            }
            Some(cert)
        }
    }
}

// ---------------------------------------------------------------------------
// Saring Rule Table & Whitelist Hot-Reloader
// ---------------------------------------------------------------------------

struct FilterState {
    blob: Vec<u8>,
    blob_mtime: Option<SystemTime>,
    whitelist: HashSet<String>,
    state_mtime: Option<SystemTime>,
    last_check: Instant,
}

struct SharedState {
    ca: CertAuthority,
    filter: RwLock<FilterState>,
    blocked_hosts: AtomicU64,
    injected_pages: AtomicU64,
}

impl SharedState {
    fn new(ca: CertAuthority) -> Self {
        let mut st = FilterState {
            blob: Vec::new(),
            blob_mtime: None,
            whitelist: HashSet::new(),
            state_mtime: None,
            last_check: Instant::now() - Duration::from_secs(60),
        };
        reload_filter(&mut st);
        Self {
            ca,
            filter: RwLock::new(st),
            blocked_hosts: AtomicU64::new(0),
            injected_pages: AtomicU64::new(0),
        }
    }

    fn maybe_reload(&self) {
        let needs = self
            .filter
            .read()
            .map(|f| f.last_check.elapsed() >= Duration::from_secs(10))
            .unwrap_or(false);
        if needs {
            if let Ok(mut w) = self.filter.write() {
                if w.last_check.elapsed() >= Duration::from_secs(10) {
                    reload_filter(&mut w);
                }
            }
        }
    }

    fn is_host_blocked(&self, host: &str) -> bool {
        self.maybe_reload();
        if let Ok(f) = self.filter.read() {
            if let Some(names) = Names::view(&f.blob) {
                // Only hard-block DENY | BLOCK at CONNECT level so hosts with $popup-only rules
                // don't break legitimate direct visits or embedded video players; $popup is
                // enforced inside MITM on actual cross-site popup navigations + JS scriptlet.
                return names.blocked(host.as_bytes());
            }
        }
        false
    }

    fn is_request_blocked(&self, full_url: &str, page_host: &str, navigation: bool) -> bool {
        let lower_url = full_url.to_ascii_lowercase();
        for pat in POPUP_PATH_PATTERNS {
            if lower_url.contains(pat) {
                return true;
            }
        }
        if let Ok(f) = self.filter.read() {
            if let Some(names) = Names::view(&f.blob) {
                let host = saring::host_of(full_url.as_bytes()).unwrap_or(b"");
                let is_cross_site_nav = navigation
                    && !page_host.is_empty()
                    && !same_site(host, page_host.as_bytes());
                // Only apply $popup on cross-site navigations, and never apply $third-party on
                // top-level navigations.
                let eff_page_host = if navigation { host } else { page_host.as_bytes() };
                return names.request_blocked(full_url.as_bytes(), eff_page_host, is_cross_site_nav);
            }
        }
        false
    }

    fn is_whitelisted(&self, host: &str) -> bool {
        let lower = host.to_ascii_lowercase();
        if let Ok(f) = self.filter.read() {
            for w in &f.whitelist {
                if lower == *w || (lower.len() > w.len() && lower.ends_with(w) && lower.as_bytes()[lower.len() - w.len() - 1] == b'.') {
                    return true;
                }
            }
        }
        false
    }
}

fn reload_filter(st: &mut FilterState) {
    st.last_check = Instant::now();
    let path = if Path::new(NAMES_PRIMARY).is_file() {
        NAMES_PRIMARY
    } else {
        NAMES_FALLBACK
    };
    if let Ok(meta) = fs::metadata(path) {
        let mtime = meta.modified().ok();
        if mtime != st.blob_mtime {
            if let Ok(data) = fs::read(path) {
                if Names::open(&data).is_some() {
                    st.blob = data;
                    st.blob_mtime = mtime;
                }
            }
        }
    }
    if let Ok(meta) = fs::metadata(STATE_PATH) {
        let mtime = meta.modified().ok();
        if mtime != st.state_mtime {
            if let Ok(text) = fs::read_to_string(STATE_PATH) {
                let mut set = HashSet::new();
                for line in text.lines() {
                    if let Some(val) = line.strip_prefix("popups=") {
                        let clean = val
                            .trim()
                            .trim_start_matches("https://")
                            .trim_start_matches("http://")
                            .trim_start_matches("[*.]")
                            .split('/')
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if !clean.is_empty() {
                            set.insert(clean);
                        }
                    }
                }
                st.whitelist = set;
                st.state_mtime = mtime;
            }
        }
    }
}

fn should_passthrough(host: &str, port: u16, shared: &SharedState) -> bool {
    if port != 443 {
        return true;
    }
    // IP literal (IPv4 or IPv6)
    if host.starts_with('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if shared.is_whitelisted(host) {
        return true;
    }
    let lower = host.to_ascii_lowercase();
    for suffix in PASSTHROUGH_SUFFIXES {
        if lower == *suffix
            || (lower.len() > suffix.len()
                && lower.ends_with(suffix)
                && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// BoringSSL Stream Wrapper
// ---------------------------------------------------------------------------

struct TlsStream {
    ssl: *mut SSL,
    sock: TcpStream,
}

impl TlsStream {
    fn accept(ca: &CertAuthority, sock: TcpStream, host: &str) -> Option<Self> {
        let cert = ca.leaf_for(host)?;
        unsafe {
            let ssl = SSL_new(ca.server_ctx);
            if ssl.is_null() {
                X509_free(cert);
                return None;
            }
            let ok = SSL_use_certificate(ssl, cert) == 1
                && SSL_use_PrivateKey(ssl, ca.leaf_key) == 1
                && SSL_set_fd(ssl, sock.as_raw_fd()) == 1;
            X509_free(cert);
            if !ok {
                SSL_free(ssl);
                return None;
            }
            let rc = SSL_accept(ssl);
            if rc != 1 {
                let err = SSL_get_error(ssl, rc);
                eprintln!("saring_proxy: err ssl_accept host={host} ssl_err={err}");
                SSL_free(ssl);
                return None;
            }
            Some(Self { ssl, sock })
        }
    }

    fn connect(ca: &CertAuthority, sock: TcpStream, host: &str) -> Option<Self> {
        let c_host = CString::new(host).ok()?;
        // Offer only http/1.1 to upstream so our HTTP/1.1 parser & zero-copy streamer works cleanly.
        const ALPN_HTTP11: &[u8] = b"\x08http/1.1";
        unsafe {
            let ssl = SSL_new(ca.client_ctx);
            if ssl.is_null() {
                return None;
            }
            SSL_set_tlsext_host_name(ssl, c_host.as_ptr());
            SSL_set_alpn_protos(ssl, ALPN_HTTP11.as_ptr(), ALPN_HTTP11.len() as c_uint);
            if SSL_set_fd(ssl, sock.as_raw_fd()) != 1 {
                SSL_free(ssl);
                return None;
            }
            let rc = SSL_connect(ssl);
            if rc != 1 {
                let err = SSL_get_error(ssl, rc);
                eprintln!("saring_proxy: err ssl_connect host={host} ssl_err={err}");
                SSL_free(ssl);
                return None;
            }
            Some(Self { ssl, sock })
        }
    }

    fn raw_fd(&self) -> c_int {
        self.sock.as_raw_fd()
    }

    fn pending(&self) -> usize {
        unsafe { SSL_pending(self.ssl).max(0) as usize }
    }

    fn clear_timeouts(&self) {
        let _ = self.sock.set_read_timeout(None);
        let _ = self.sock.set_write_timeout(None);
    }

    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        let n = unsafe { SSL_read(self.ssl, buf.as_mut_ptr().cast::<c_void>(), buf.len() as c_int) };
        if n > 0 {
            Ok(n as usize)
        } else if n == 0 {
            Ok(0)
        } else {
            Err(())
        }
    }

    fn write_all_tls(&mut self, mut data: &[u8]) -> Result<(), ()> {
        while !data.is_empty() {
            let n = unsafe {
                SSL_write(
                    self.ssl,
                    data.as_ptr().cast::<c_void>(),
                    data.len().min(32 * 1024) as c_int,
                )
            };
            if n <= 0 {
                return Err(());
            }
            data = &data[n as usize..];
        }
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        unsafe {
            SSL_shutdown(self.ssl);
            SSL_free(self.ssl);
        }
    }
}

// ---------------------------------------------------------------------------
// Buffered Reader over TlsStream
// ---------------------------------------------------------------------------

struct BufTls {
    tls: TlsStream,
    buf: Vec<u8>,
    pos: usize,
}

impl BufTls {
    fn new(tls: TlsStream) -> Self {
        Self { tls, buf: Vec::with_capacity(16 * 1024), pos: 0 }
    }

    fn compact(&mut self) {
        if self.pos > 0 {
            if self.pos >= self.buf.len() {
                self.buf.clear();
            } else {
                self.buf.drain(..self.pos);
            }
            self.pos = 0;
        }
    }

    fn read_until_headers_end(&mut self) -> Result<Option<Vec<u8>>, ()> {
        self.compact();
        loop {
            if let Some(idx) = find_crlf_crlf(&self.buf) {
                let end = idx + 4;
                let hdr = self.buf[..end].to_vec();
                self.pos = end;
                return Ok(Some(hdr));
            }
            if self.buf.len() >= MAX_HEADER_BYTES {
                return Err(());
            }
            let mut tmp = [0u8; 8192];
            let n = self.tls.read_chunk(&mut tmp)?;
            if n == 0 {
                return if self.buf.is_empty() { Ok(None) } else { Err(()) };
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn read_exact_or_stream<F: FnMut(&[u8]) -> Result<(), ()>>(
        &mut self,
        mut remaining: usize,
        mut sink: F,
    ) -> Result<(), ()> {
        while remaining > 0 {
            let avail = self.buf.len().saturating_sub(self.pos);
            if avail > 0 {
                let take = avail.min(remaining);
                sink(&self.buf[self.pos..self.pos + take])?;
                self.pos += take;
                remaining -= take;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
            } else {
                let mut tmp = [0u8; 32 * 1024];
                let want = remaining.min(tmp.len());
                let n = self.tls.read_chunk(&mut tmp[..want])?;
                if n == 0 {
                    return Err(());
                }
                sink(&tmp[..n])?;
                remaining -= n;
            }
        }
        Ok(())
    }

    fn read_line_crlf(&mut self) -> Result<Vec<u8>, ()> {
        loop {
            let slice = &self.buf[self.pos..];
            if let Some(idx) = find_crlf(slice) {
                let line = slice[..idx].to_vec();
                self.pos += idx + 2;
                return Ok(line);
            }
            if slice.len() > 8192 {
                return Err(());
            }
            self.compact();
            let mut tmp = [0u8; 4096];
            let n = self.tls.read_chunk(&mut tmp)?;
            if n == 0 {
                return Err(());
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn read_chunked<F: FnMut(&[u8]) -> Result<(), ()>>(&mut self, mut sink: F) -> Result<(), ()> {
        loop {
            let line = self.read_line_crlf()?;
            let line_str = std::str::from_utf8(&line).map_err(|_| ())?;
            let size_hex = line_str.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
            if size == 0 {
                // Drain trailing headers until empty line.
                loop {
                    let t = self.read_line_crlf()?;
                    if t.is_empty() {
                        break;
                    }
                }
                return Ok(());
            }
            self.read_exact_or_stream(size, &mut sink)?;
            // Expect trailing CRLF after chunk data.
            let _ = self.read_line_crlf()?;
        }
    }

    fn stream_chunked_raw(&mut self, dst: &mut TlsStream) -> Result<(), ()> {
        loop {
            let line = self.read_line_crlf()?;
            let line_str = std::str::from_utf8(&line).map_err(|_| ())?;
            let size_hex = line_str.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
            dst.write_all_tls(&line)?;
            dst.write_all_tls(b"\r\n")?;
            if size == 0 {
                loop {
                    let t = self.read_line_crlf()?;
                    dst.write_all_tls(&t)?;
                    dst.write_all_tls(b"\r\n")?;
                    if t.is_empty() {
                        break;
                    }
                }
                return Ok(());
            }
            self.read_exact_or_stream(size, |chunk| dst.write_all_tls(chunk))?;
            let _ = self.read_line_crlf()?;
            dst.write_all_tls(b"\r\n")?;
        }
    }

    fn read_to_eof<F: FnMut(&[u8]) -> Result<(), ()>>(&mut self, mut sink: F) -> Result<(), ()> {
        if self.pos < self.buf.len() {
            sink(&self.buf[self.pos..])?;
            self.buf.clear();
            self.pos = 0;
        }
        let mut tmp = [0u8; 32 * 1024];
        loop {
            match self.tls.read_chunk(&mut tmp) {
                Ok(0) => return Ok(()),
                Ok(n) => sink(&tmp[..n])?,
                Err(_) => return Ok(()),
            }
        }
    }
}

fn find_crlf_crlf(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}

// ---------------------------------------------------------------------------
// Gzip Decompression (libz) & HTML Scriptlet Injection
// ---------------------------------------------------------------------------

fn gunzip(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() {
        return Some(Vec::new());
    }
    let mut strm = ZStream {
        next_in: input.as_ptr(),
        avail_in: input.len() as c_uint,
        total_in: 0,
        next_out: ptr::null_mut(),
        avail_out: 0,
        total_out: 0,
        msg: ptr::null(),
        state: ptr::null_mut(),
        zalloc: ptr::null_mut(),
        zfree: ptr::null_mut(),
        opaque: ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    let ver = b"1.2.11\0";
    unsafe {
        // 47 = 32 + 15: auto-detect gzip or zlib header.
        if inflateInit2_(
            &mut strm,
            47,
            ver.as_ptr().cast::<c_char>(),
            std::mem::size_of::<ZStream>() as c_int,
        ) != Z_OK
        {
            return None;
        }
        let mut out = Vec::with_capacity((input.len() * 3).min(MAX_HTML_BUFFER));
        let mut chunk = [0u8; 32 * 1024];
        let mut ok = false;
        loop {
            strm.next_out = chunk.as_mut_ptr();
            strm.avail_out = chunk.len() as c_uint;
            let rc = inflate(&mut strm, Z_NO_FLUSH);
            let produced = chunk.len() - strm.avail_out as usize;
            if produced > 0 {
                if out.len() + produced > MAX_HTML_BUFFER * 2 {
                    break;
                }
                out.extend_from_slice(&chunk[..produced]);
            }
            if rc == Z_STREAM_END {
                ok = true;
                break;
            }
            if rc != Z_OK || (produced == 0 && strm.avail_in == 0) {
                break;
            }
        }
        inflateEnd(&mut strm);
        ok.then_some(out)
    }
}

fn unbrotli(input: &[u8]) -> Option<Vec<u8>> {
    if input.is_empty() {
        return Some(Vec::new());
    }
    unsafe {
        let state = BrotliDecoderCreateInstance(ptr::null(), ptr::null(), ptr::null_mut());
        if state.is_null() {
            return None;
        }
        let mut avail_in = input.len();
        let mut next_in = input.as_ptr();
        let mut out = Vec::with_capacity((input.len() * 3).min(MAX_HTML_BUFFER));
        let mut chunk = [0u8; 32 * 1024];
        let mut total_out: usize = 0;
        let mut ok = false;
        loop {
            let mut avail_out = chunk.len();
            let mut next_out = chunk.as_mut_ptr();
            let rc = BrotliDecoderDecompressStream(
                state,
                &mut avail_in,
                &mut next_in,
                &mut avail_out,
                &mut next_out,
                &mut total_out,
            );
            let produced = chunk.len() - avail_out;
            if produced > 0 {
                if out.len() + produced > MAX_HTML_BUFFER * 2 {
                    break;
                }
                out.extend_from_slice(&chunk[..produced]);
            }
            if rc == BROTLI_RESULT_SUCCESS {
                ok = true;
                break;
            }
            if rc != BROTLI_RESULT_NEEDS_MORE_OUTPUT {
                break;
            }
        }
        BrotliDecoderDestroyInstance(state);
        ok.then_some(out)
    }
}

fn extract_csp_nonce(csp: &str) -> Option<String> {
    let lower = csp.to_ascii_lowercase();
    let idx = lower.find("'nonce-")?;
    let rest = &csp[idx + 7..];
    let end = rest.find('\'')?;
    let nonce = &rest[..end];
    if !nonce.is_empty() && nonce.len() <= 128 && nonce.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'<') {
        Some(nonce.to_string())
    } else {
        None
    }
}

fn inject_scriptlet(html: &[u8], nonce: Option<&str>) -> Vec<u8> {
    let tag = match nonce {
        Some(n) => format!("<script data-saring=\"1\" nonce=\"{n}\">{ANTI_POPUP_SCRIPT}</script>"),
        None => format!("<script data-saring=\"1\">{ANTI_POPUP_SCRIPT}</script>"),
    };
    let tag_bytes = tag.as_bytes();
    let mut out = Vec::with_capacity(html.len() + tag_bytes.len());

    // Find `<head` (case-insensitive) and inject immediately after its closing `>`.
    if let Some(pos) = find_tag_end_ci(html, b"<head") {
        out.extend_from_slice(&html[..pos]);
        out.extend_from_slice(tag_bytes);
        out.extend_from_slice(&html[pos..]);
        return out;
    }
    if let Some(pos) = find_tag_end_ci(html, b"<html") {
        out.extend_from_slice(&html[..pos]);
        out.extend_from_slice(tag_bytes);
        out.extend_from_slice(&html[pos..]);
        return out;
    }
    out.extend_from_slice(tag_bytes);
    out.extend_from_slice(html);
    out
}

fn find_tag_end_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    let n = needle_lower.len();
    if haystack.len() < n + 1 {
        return None;
    }
    let scan_limit = haystack.len().min(64 * 1024);
    for i in 0..=scan_limit.saturating_sub(n + 1) {
        if haystack[i] == b'<'
            && haystack[i..i + n]
                .iter()
                .zip(needle_lower)
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            let next = haystack[i + n];
            if next == b'>' || next.is_ascii_whitespace() {
                if let Some(gt) = haystack[i + n..].iter().position(|&b| b == b'>') {
                    return Some(i + n + gt + 1);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Connection Handling (CONNECT + MITM + Raw Passthrough)
// ---------------------------------------------------------------------------

fn configure_sock(s: &TcpStream) {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
    let _ = s.set_write_timeout(Some(IO_TIMEOUT));
}

fn connect_upstream(host: &str, port: u16) -> Option<TcpStream> {
    let addrs = (host, port).to_socket_addrs().ok()?;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            configure_sock(&s);
            return Some(s);
        }
    }
    None
}

fn tunnel_raw(mut client: TcpStream, mut upstream: TcpStream) {
    // Clear finite timeouts on raw TCP passthrough tunnels so long-lived HTTP/2, WebSocket,
    // and streaming connections stay alive indefinitely until either peer closes.
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    let Ok(mut c2) = client.try_clone() else {
        return;
    };
    let Ok(mut u2) = upstream.try_clone() else {
        return;
    };
    let t = thread::spawn(move || {
        let mut buf = [0u8; 32 * 1024];
        while let Ok(n) = c2.read(&mut buf) {
            if n == 0 || u2.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = u2.shutdown(Shutdown::Write);
    });
    let mut buf = [0u8; 32 * 1024];
    while let Ok(n) = upstream.read(&mut buf) {
        if n == 0 || client.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
}

/// Bidirectional single-threaded `poll()` relay for upgraded TLS connections (e.g. 101 WebSocket).
/// BoringSSL `SSL*` is not safe for concurrent read/write from two threads, so polling both FDs
/// on one thread keeps WebSocket frames fast, zero-overhead, and memory-safe.
fn tunnel_tls_raw(mut client: BufTls, mut upstream: BufTls) {
    if client.pos < client.buf.len() {
        if upstream.tls.write_all_tls(&client.buf[client.pos..]).is_err() {
            return;
        }
        client.buf.clear();
        client.pos = 0;
    }
    if upstream.pos < upstream.buf.len() {
        if client.tls.write_all_tls(&upstream.buf[upstream.pos..]).is_err() {
            return;
        }
        upstream.buf.clear();
        upstream.pos = 0;
    }
    client.tls.clear_timeouts();
    upstream.tls.clear_timeouts();

    let c_fd = client.tls.raw_fd();
    let u_fd = upstream.tls.raw_fd();
    let mut buf = [0u8; 32 * 1024];

    loop {
        if client.tls.pending() > 0 {
            match client.tls.read_chunk(&mut buf) {
                Ok(0) | Err(()) => break,
                Ok(n) => {
                    if upstream.tls.write_all_tls(&buf[..n]).is_err() {
                        break;
                    }
                    continue;
                }
            }
        }
        if upstream.tls.pending() > 0 {
            match upstream.tls.read_chunk(&mut buf) {
                Ok(0) | Err(()) => break,
                Ok(n) => {
                    if client.tls.write_all_tls(&buf[..n]).is_err() {
                        break;
                    }
                    continue;
                }
            }
        }

        let mut fds = [
            PollFd { fd: c_fd, events: POLLIN, revents: 0 },
            PollFd { fd: u_fd, events: POLLIN, revents: 0 },
        ];
        let rc = unsafe { poll(fds.as_mut_ptr(), 2, 120_000) };
        if rc <= 0 {
            break;
        }
        if fds[0].revents & (POLLIN | POLLHUP | POLLERR) != 0 {
            match client.tls.read_chunk(&mut buf) {
                Ok(0) | Err(()) => break,
                Ok(n) => {
                    if upstream.tls.write_all_tls(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        if fds[1].revents & (POLLIN | POLLHUP | POLLERR) != 0 {
            match upstream.tls.read_chunk(&mut buf) {
                Ok(0) | Err(()) => break,
                Ok(n) => {
                    if client.tls.write_all_tls(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.starts_with('[') {
        let end = authority.find(']')?;
        let host = &authority[..=end];
        let port = authority[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((authority.to_string(), default_port))
}

fn handle_mitm(
    client_sock: TcpStream,
    host: &str,
    port: u16,
    shared: &SharedState,
) {
    let Some(client_tls) = TlsStream::accept(&shared.ca, client_sock, host) else {
        return;
    };
    let Some(up_sock) = connect_upstream(host, port) else {
        eprintln!("saring_proxy: err connect_upstream host={host}:{port}");
        return;
    };
    let Some(up_tls) = TlsStream::connect(&shared.ca, up_sock, host) else {
        return;
    };

    let mut client = BufTls::new(client_tls);
    let mut upstream = BufTls::new(up_tls);
    let mut req_count: usize = 0;

    loop {
        let Ok(Some(req_hdr_bytes)) = client.read_until_headers_end() else {
            break;
        };
        let req_hdr_str = String::from_utf8_lossy(&req_hdr_bytes);
        let mut lines = req_hdr_str.split("\r\n");
        let Some(req_line) = lines.next() else {
            break;
        };
        let mut parts = req_line.split_whitespace();
        let (Some(method), Some(path), Some(_ver)) = (parts.next(), parts.next(), parts.next()) else {
            break;
        };

        let mut req_content_len: Option<usize> = None;
        let mut req_chunked = false;
        let mut req_close = false;
        let mut is_html_accept = false;
        let mut is_doc_dest = false;
        let mut referer_host = String::new();
        let mut is_upgrade = false;
        let mut raw_headers: Vec<(&str, &str)> = Vec::new();

        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("content-length") {
                    req_content_len = v.parse().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                    req_chunked = true;
                } else if k.eq_ignore_ascii_case("connection") {
                    let vl = v.to_ascii_lowercase();
                    if vl.contains("close") {
                        req_close = true;
                    }
                    if vl.contains("upgrade") {
                        is_upgrade = true;
                    }
                } else if k.eq_ignore_ascii_case("accept") && v.to_ascii_lowercase().contains("text/html") {
                    is_html_accept = true;
                } else if k.eq_ignore_ascii_case("sec-fetch-dest") {
                    let vl = v.to_ascii_lowercase();
                    if vl == "document" || vl == "iframe" {
                        is_doc_dest = true;
                    }
                } else if k.eq_ignore_ascii_case("referer") {
                    if let Some(rh) = saring::host_of(v.as_bytes()) {
                        referer_host = String::from_utf8_lossy(rh).to_string();
                    }
                }
                raw_headers.push((k, v));
            }
        }

        // Subresource & navigation URL block check.
        let full_url = format!("https://{host}{path}");
        let is_nav = is_doc_dest || (method.eq_ignore_ascii_case("GET") && is_html_accept && referer_host.is_empty());
        if shared.is_request_blocked(&full_url, &referer_host, is_nav) {
            shared.blocked_hosts.fetch_add(1, Ordering::Relaxed);
            // Drain any request body before replying cleanly.
            if let Some(cl) = req_content_len {
                if client.read_exact_or_stream(cl, |_| Ok(())).is_err() {
                    break;
                }
            } else if req_chunked && client.read_chunked(|_| Ok(())).is_err() {
                break;
            }
            let _ = client.tls.write_all_tls(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            );
            if req_close {
                break;
            }
            continue;
        }

        // Rebuild request headers: advertise `gzip, br` (both decoded natively) on HTML/document/iframe
        // and embed-page requests so upstream doesn't pick zstd and bypass scriptlet injection.
        let path_lc = path.to_ascii_lowercase();
        let want_html = is_doc_dest
            || is_html_accept
            || path_lc.contains(".html")
            || path_lc.contains(".php")
            || path_lc.contains("embed=");
        let mut out_req = Vec::with_capacity(req_hdr_bytes.len() + 32);
        out_req.extend_from_slice(req_line.as_bytes());
        out_req.extend_from_slice(b"\r\n");
        let mut saw_ae = false;
        for (k, v) in &raw_headers {
            if want_html && k.eq_ignore_ascii_case("accept-encoding") {
                out_req.extend_from_slice(b"Accept-Encoding: gzip, br\r\n");
                saw_ae = true;
                continue;
            }
            out_req.extend_from_slice(k.as_bytes());
            out_req.extend_from_slice(b": ");
            out_req.extend_from_slice(v.as_bytes());
            out_req.extend_from_slice(b"\r\n");
        }
        if want_html && !saw_ae {
            out_req.extend_from_slice(b"Accept-Encoding: gzip, br\r\n");
        }
        out_req.extend_from_slice(b"\r\n");

        let has_req_body = req_content_len.unwrap_or(0) > 0 || req_chunked;
        let mut write_ok = upstream.tls.write_all_tls(&out_req).is_ok();
        if !write_ok && req_count > 0 && !has_req_body {
            // Reconnect stale keep-alive upstream socket once for bodyless requests.
            if let Some(new_sock) = connect_upstream(host, port) {
                if let Some(new_tls) = TlsStream::connect(&shared.ca, new_sock, host) {
                    upstream = BufTls::new(new_tls);
                    write_ok = upstream.tls.write_all_tls(&out_req).is_ok();
                }
            }
        }
        if !write_ok {
            break;
        }
        if let Some(cl) = req_content_len {
            if client.read_exact_or_stream(cl, |c| upstream.tls.write_all_tls(c)).is_err() {
                break;
            }
        } else if req_chunked && client.stream_chunked_raw(&mut upstream.tls).is_err() {
            break;
        }

        // Read upstream response headers, forwarding any 1xx informational responses
        // (100 Continue, 102 Processing, 103 Early Hints) until the final response arrives.
        let mut resp_hdr_bytes = match upstream.read_until_headers_end() {
            Ok(Some(b)) => b,
            _ if req_count > 0 && !has_req_body => {
                // Upstream closed idle keep-alive socket before replying; retry once on fresh socket.
                let Some(new_sock) = connect_upstream(host, port) else {
                    break;
                };
                let Some(new_tls) = TlsStream::connect(&shared.ca, new_sock, host) else {
                    break;
                };
                upstream = BufTls::new(new_tls);
                if upstream.tls.write_all_tls(&out_req).is_err() {
                    break;
                }
                match upstream.read_until_headers_end() {
                    Ok(Some(b)) => b,
                    _ => break,
                }
            }
            _ => break,
        };
        req_count += 1;

        let mut status_code: u16;
        loop {
            let hdr_preview = String::from_utf8_lossy(&resp_hdr_bytes);
            let first = hdr_preview.split("\r\n").next().unwrap_or("");
            status_code = first
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
            if (100..200).contains(&status_code) && status_code != 101 {
                if client.tls.write_all_tls(&resp_hdr_bytes).is_err() {
                    return;
                }
                match upstream.read_until_headers_end() {
                    Ok(Some(next_hdr)) => {
                        resp_hdr_bytes = next_hdr;
                        continue;
                    }
                    _ => return,
                }
            }
            break;
        }

        let resp_hdr_str = String::from_utf8_lossy(&resp_hdr_bytes);
        let mut rlines = resp_hdr_str.split("\r\n");
        let Some(status_line) = rlines.next() else {
            break;
        };

        let mut resp_content_len: Option<usize> = None;
        let mut resp_chunked = false;
        let mut resp_close = false;
        let mut is_html_resp = false;
        let mut is_gzip = false;
        let mut is_brotli = false;
        let mut other_encoding = false;
        let mut csp_nonce: Option<String> = None;
        let mut resp_headers: Vec<(&str, &str)> = Vec::new();

        for line in rlines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("content-length") {
                    resp_content_len = v.parse().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                    resp_chunked = true;
                } else if k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close") {
                    resp_close = true;
                } else if k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("text/html") {
                    is_html_resp = true;
                } else if k.eq_ignore_ascii_case("content-encoding") {
                    let vl = v.to_ascii_lowercase();
                    if vl == "gzip" || vl == "x-gzip" || vl == "deflate" {
                        is_gzip = true;
                    } else if vl == "br" {
                        is_brotli = true;
                    } else if vl != "identity" && !vl.is_empty() {
                        other_encoding = true;
                    }
                } else if k.eq_ignore_ascii_case("content-security-policy") && csp_nonce.is_none() {
                    csp_nonce = extract_csp_nonce(v);
                }
                resp_headers.push((k, v));
            }
        }

        let no_body = method.eq_ignore_ascii_case("HEAD")
            || (100..200).contains(&status_code)
            || status_code == 204
            || status_code == 304;

        let should_inject = !no_body
            && !is_upgrade
            && is_html_resp
            && !other_encoding
            && resp_content_len.map_or(true, |cl| cl <= MAX_HTML_BUFFER);
        if is_html_resp && other_encoding {
            eprintln!("saring_proxy: skip_inject other_encoding host={host}{path}");
        }

        if should_inject {
            let mut body = Vec::new();
            let mut overflow = false;
            let read_res = if resp_chunked {
                upstream.read_chunked(|chunk| {
                    if body.len() + chunk.len() > MAX_HTML_BUFFER {
                        overflow = true;
                        return Err(());
                    }
                    body.extend_from_slice(chunk);
                    Ok(())
                })
            } else if let Some(cl) = resp_content_len {
                upstream.read_exact_or_stream(cl, |chunk| {
                    body.extend_from_slice(chunk);
                    Ok(())
                })
            } else {
                resp_close = true;
                upstream.read_to_eof(|chunk| {
                    if body.len() + chunk.len() > MAX_HTML_BUFFER {
                        overflow = true;
                        return Err(());
                    }
                    body.extend_from_slice(chunk);
                    Ok(())
                })
            };

            if read_res.is_err() || overflow {
                eprintln!("saring_proxy: err html_read host={host} overflow={overflow}");
                break;
            }

            let decoded = if is_gzip || is_brotli {
                let res = if is_brotli { unbrotli(&body) } else { gunzip(&body) };
                match res {
                    Some(d) => d,
                    None => {
                        // Fallback: forward original compressed body with clean Content-Length
                        // (never leave Transfer-Encoding: chunked on an already-dechunked body).
                        let mut fb_hdr = Vec::with_capacity(resp_hdr_bytes.len() + 64);
                        fb_hdr.extend_from_slice(status_line.as_bytes());
                        fb_hdr.extend_from_slice(b"\r\n");
                        for (k, v) in &resp_headers {
                            if k.eq_ignore_ascii_case("content-length")
                                || k.eq_ignore_ascii_case("transfer-encoding")
                            {
                                continue;
                            }
                            fb_hdr.extend_from_slice(k.as_bytes());
                            fb_hdr.extend_from_slice(b": ");
                            fb_hdr.extend_from_slice(v.as_bytes());
                            fb_hdr.extend_from_slice(b"\r\n");
                        }
                        fb_hdr.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
                        if client.tls.write_all_tls(&fb_hdr).is_err()
                            || client.tls.write_all_tls(&body).is_err()
                        {
                            break;
                        }
                        if req_close || resp_close {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                body
            };

            let injected = inject_scriptlet(&decoded, csp_nonce.as_deref());
            shared.injected_pages.fetch_add(1, Ordering::Relaxed);

            let mut out_resp = Vec::with_capacity(resp_hdr_bytes.len() + 64);
            out_resp.extend_from_slice(status_line.as_bytes());
            out_resp.extend_from_slice(b"\r\n");
            for (k, v) in &resp_headers {
                if k.eq_ignore_ascii_case("content-length")
                    || k.eq_ignore_ascii_case("content-encoding")
                    || k.eq_ignore_ascii_case("transfer-encoding")
                {
                    continue;
                }
                // If site has CSP without a nonce, drop only CSP so our inline shield runs.
                if csp_nonce.is_none() && k.eq_ignore_ascii_case("content-security-policy") {
                    continue;
                }
                out_resp.extend_from_slice(k.as_bytes());
                out_resp.extend_from_slice(b": ");
                out_resp.extend_from_slice(v.as_bytes());
                out_resp.extend_from_slice(b"\r\n");
            }
            out_resp.extend_from_slice(format!("Content-Length: {}\r\n\r\n", injected.len()).as_bytes());

            if client.tls.write_all_tls(&out_resp).is_err()
                || client.tls.write_all_tls(&injected).is_err()
            {
                break;
            }
        } else {
            // Fast-path zero-buffer streaming for video/audio/images/JS/CSS/JSON/WebSocket.
            if client.tls.write_all_tls(&resp_hdr_bytes).is_err() {
                break;
            }
            if status_code == 101 {
                // WebSocket / protocol upgrade: switch to bidirectional TLS frame relay.
                tunnel_tls_raw(client, upstream);
                return;
            }
            if !no_body {
                let res = if resp_chunked {
                    upstream.stream_chunked_raw(&mut client.tls)
                } else if let Some(cl) = resp_content_len {
                    upstream.read_exact_or_stream(cl, |c| client.tls.write_all_tls(c))
                } else {
                    resp_close = true;
                    upstream.read_to_eof(|c| client.tls.write_all_tls(c))
                };
                if res.is_err() {
                    break;
                }
            }
        }

        if req_close || resp_close {
            break;
        }
    }
}

fn handle_client(mut client: TcpStream, shared: Arc<SharedState>) {
    configure_sock(&client);
    let mut head = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        if let Some(pos) = find_crlf_crlf(&head) {
            break pos + 4;
        }
        if head.len() >= MAX_HEADER_BYTES {
            return;
        }
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&tmp[..n]),
        }
    };

    let Ok(req_str) = std::str::from_utf8(&head[..hdr_end]) else {
        return;
    };
    let Some(first_line) = req_str.split("\r\n").next() else {
        return;
    };
    let mut parts = first_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        if shared.is_host_blocked(&host) {
            shared.blocked_hosts.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        if should_passthrough(&host, port, &shared) {
            let Some(upstream) = connect_upstream(&host, port) else {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                return;
            };
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .is_err()
            {
                return;
            }
            tunnel_raw(client, upstream);
            return;
        }
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        handle_mitm(client, &host, port, &shared);
    } else if let Some(rest) = target.strip_prefix("http://") {
        // Plain HTTP proxy request: block or forward directly.
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let Some((host, port)) = parse_host_port(authority, 80) else {
            return;
        };
        if shared.is_host_blocked(&host) || shared.is_request_blocked(target, "", true) {
            shared.blocked_hosts.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        let Some(mut upstream) = connect_upstream(&host, port) else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        };
        let ver = parts.next().unwrap_or("HTTP/1.1");
        let rewritten_first = format!("{method} {path} {ver}\r\n");
        let rest_hdrs = req_str
            .split_once("\r\n")
            .map(|(_, r)| r)
            .unwrap_or("\r\n");
        if upstream.write_all(rewritten_first.as_bytes()).is_err()
            || upstream.write_all(rest_hdrs.as_bytes()).is_err()
            || upstream.write_all(&head[hdr_end..]).is_err()
        {
            return;
        }
        tunnel_raw(client, upstream);
    } else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
    }
}

fn set_ready_prop(val: &str) {
    let _ = Command::new("/system/bin/setprop")
        .args(["sys.yasvara.saring_proxy.addr", val])
        .status();
}

fn main() {
    let Some(ca) = CertAuthority::init() else {
        eprintln!("saring_proxy: fatal: failed to initialize local CA");
        std::process::exit(1);
    };
    let shared = Arc::new(SharedState::new(ca));
    let listener = match TcpListener::bind(LISTEN_ADDR) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("saring_proxy: fatal: bind {LISTEN_ADDR}: {e}");
            std::process::exit(1);
        }
    };
    set_ready_prop(LISTEN_ADDR);
    eprintln!("saring_proxy: listening on {LISTEN_ADDR} (same_site check ready={})", same_site(b"a.b.com", b"b.com"));

    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        let st = Arc::clone(&shared);
        let _ = thread::Builder::new()
            .name("saring-conn".into())
            .stack_size(512 * 1024)
            .spawn(move || handle_client(stream, st));
    }
}
