/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
package org.yasvara.unduh.hook;

import android.app.ActivityThread;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemProperties;
import android.text.TextUtils;
import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Kait companion module for Chromium-based browsers (Chrome, Brave, Edge).
 *
 * <p>Intercepts BOTH:
 * <ul>
 *   <li>{@code magnet:} and {@code .torrent} intents via {@link KaitDirectHook} on
 *       {@code ContextWrapper.startActivity(Intent)}.</li>
 *   <li>Chromium's internal HTTP/HTTPS downloads via {@code DownloadInfo.createDownloadInfo},
 *       {@code DownloadManagerService.onDownloadItemCreated}, and
 *       {@code DownloadController.enqueueAndroidDownloadManagerRequest}, cancelling Chrome's
 *       duplicate transfer and handing the URL (with cookies &amp; referer) directly to
 *       Yasvara's native {@code unduhd} daemon + Laras progress notifications.</li>
 * </ul>
 */
public final class UnduhHookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "YasvaraUnduhHook";
    private static final String SOCKET_NAME = "unduhd";
    private static final String PROP_ENABLED = "persist.yasvara.unduh.enabled";
    private static final String PROP_BROWSER_HOOK = "persist.yasvara.unduh.browser_hook";
    private static final String PROP_SEGMENTS = "persist.yasvara.unduh.segments";

    private static final String CLS_DOWNLOAD_INFO =
            "org.chromium.chrome.browser.download.DownloadInfo";
    private static final String CLS_DOWNLOAD_ITEM =
            "org.chromium.chrome.browser.download.DownloadItem";
    private static final String CLS_DOWNLOAD_MGR_SVC =
            "org.chromium.chrome.browser.download.DownloadManagerService";
    private static final String CLS_DOWNLOAD_CTRL =
            "org.chromium.chrome.browser.download.DownloadController";
    private static final String CLS_OTR_PROFILE_ID =
            "org.chromium.chrome.browser.profiles.OtrProfileId";
    private static final String CLS_OFFLINE_AGGREGATOR =
            "org.chromium.components.offline_items_collection.OfflineContentAggregatorBridge";

    private static final Set<String> TARGET_PACKAGES = new HashSet<>(Arrays.asList(
            "com.android.chrome",
            "com.brave.browser",
            "com.microsoft.emmx"
    ));

    private static final class CapturedDownload {
        final String guid;
        final String fileName;
        final String url;
        final String mimeType;
        final String cookie;
        final String userAgent;
        final Object otrProfileId;
        final int state;
        final String referrer;

        CapturedDownload(
                String guid,
                String fileName,
                String url,
                String mimeType,
                String cookie,
                String userAgent,
                Object otrProfileId,
                int state,
                String referrer) {
            this.guid = guid;
            this.fileName = fileName;
            this.url = url;
            this.mimeType = mimeType;
            this.cookie = cookie;
            this.userAgent = userAgent;
            this.otrProfileId = otrProfileId;
            this.state = state;
            this.referrer = referrer;
        }
    }

    private static final AtomicBoolean sActivityHookInstalled = new AtomicBoolean(false);
    private static final AtomicBoolean sChromeHooksInstalled = new AtomicBoolean(false);
    private static final AtomicBoolean sAggregatorHookInstalled = new AtomicBoolean(false);
    private static volatile Object sAggregatorBridge;
    private static volatile Method sCancelMethod;
    private static volatile Class<?> sContentIdClass;
    private static final long URL_DEDUP_WINDOW_MS = 15_000L;
    private static final Map<String, Long> sRecentUrls =
            Collections.synchronizedMap(new LinkedHashMap<String, Long>(32, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                    return size() > 64;
                }
            });
    private static final Set<String> sHandedOffGuids =
            Collections.synchronizedSet(Collections.newSetFromMap(
                    new LinkedHashMap<String, Boolean>(64, 0.75f, true) {
                        @Override
                        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                            return size() > 128;
                        }
                    }));

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lp) {
        if (!TARGET_PACKAGES.contains(lp.packageName)) return;
        // Only hook the main browser process (skip GPU/sandboxed renderer/utility processes).
        if (lp.processName != null && lp.processName.contains(":")) return;

        Log.i(TAG, "Loaded into " + lp.packageName + " process=" + lp.processName);
        tryInstallAggregatorHook(lp.classLoader);
        if (!tryInstallChromiumDownloadHooks(lp.classLoader)) {
            scheduleChromeSplitProbe(0);
        }
    }

    private static void tryInstallAggregatorHook(ClassLoader cl) {
        if (cl == null || sAggregatorHookInstalled.get()) return;
        Class<?> aggCls = XposedHelpers.findClassIfExists(CLS_OFFLINE_AGGREGATOR, cl);
        if (aggCls == null) return;
        if (!sAggregatorHookInstalled.compareAndSet(false, true)) return;

        try {
            // Resolve cancelDownload(ContentId) — unminified name first, then R8-minified "a(ContentId)".
            Method cancel = null;
            for (Method m : aggCls.getDeclaredMethods()) {
                if (m.getReturnType() != void.class) continue;
                Class<?>[] params = m.getParameterTypes();
                if (params.length != 1) continue;
                Class<?> p0 = params[0];
                if (p0.isPrimitive() || p0 == String.class || p0 == Object.class) continue;
                if ("cancelDownload".equals(m.getName())) {
                    cancel = m;
                    break;
                }
                if ("a".equals(m.getName()) && cancel == null) {
                    cancel = m;
                }
            }
            if (cancel != null) {
                cancel.setAccessible(true);
                sCancelMethod = cancel;
                sContentIdClass = cancel.getParameterTypes()[0];
                Log.i(TAG, "Resolved OfflineContentAggregatorBridge cancel="
                        + cancel.getName() + "(" + sContentIdClass.getName() + ")");
            }

            XposedBridge.hookAllMethods(aggCls, "create", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object bridge = param.getResult();
                    if (bridge != null) {
                        sAggregatorBridge = bridge;
                        Log.i(TAG, "Captured OfflineContentAggregatorBridge instance");
                    }
                }
            });

            // Backup capture if OfflineContentAggregatorBridge was created before our hook ran.
            XC_MethodHook captureThis = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (sAggregatorBridge == null && param.thisObject != null) {
                        sAggregatorBridge = param.thisObject;
                    }
                }
            };
            XposedBridge.hookAllMethods(aggCls, "onItemsAdded", captureThis);
            XposedBridge.hookAllMethods(aggCls, "onItemUpdated", captureThis);
        } catch (Throwable t) {
            sAggregatorHookInstalled.set(false);
            Log.w(TAG, "Failed installing OfflineContentAggregatorBridge hook", t);
        }
    }

    private static void scheduleChromeSplitProbe(final int attempt) {
        if (sChromeHooksInstalled.get() || attempt > 10) return;
        if (attempt == 0 && !sActivityHookInstalled.compareAndSet(false, true)) return;
        try {
            new Handler(Looper.getMainLooper()).postDelayed(() -> {
                if (sChromeHooksInstalled.get()) return;
                Application app = ActivityThread.currentApplication();
                if (app != null) {
                    if (tryInstallChromiumDownloadHooks(app.getClassLoader())) return;
                    try {
                        Context splitCtx = app.createContextForSplit("chrome");
                        if (splitCtx != null
                                && tryInstallChromiumDownloadHooks(splitCtx.getClassLoader())) {
                            return;
                        }
                    } catch (Throwable ignored) {
                    }
                }
                scheduleChromeSplitProbe(attempt + 1);
            }, attempt == 0 ? 500L : 1000L);
        } catch (Throwable t) {
            Log.w(TAG, "Failed scheduling chrome split probe", t);
        }
    }

    private static boolean tryInstallChromiumDownloadHooks(ClassLoader cl) {
        if (cl == null || sChromeHooksInstalled.get()) return sChromeHooksInstalled.get();
        tryInstallAggregatorHook(cl);
        Class<?> infoCls = XposedHelpers.findClassIfExists(CLS_DOWNLOAD_INFO, cl);
        Class<?> dmsCls = XposedHelpers.findClassIfExists(CLS_DOWNLOAD_MGR_SVC, cl);
        if (infoCls == null || dmsCls == null) {
            Log.d(TAG, "Chromium download classes not yet loaded in " + cl);
            return false;
        }
        if (!sChromeHooksInstalled.compareAndSet(false, true)) return true;

        try {
            // 1. Intercept DownloadManagerService.onDownloadItemCreated & onDownloadItemUpdated
            // (1-arg methods only; avoids hooking 24-arg JNI DownloadInfo.createDownloadInfo).
            XC_MethodHook itemHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (!isBrowserHookEnabled()) return;
                    if (param.args == null || param.args.length == 0 || param.args[0] == null) return;
                    Object item = param.args[0];
                    Object info = extractDownloadInfo(item, infoCls);
                    if (info == null) return;
                    CapturedDownload dl = readDownloadInfoFields(info);
                    if (dl == null) return;
                    // state == 0 is DownloadState.IN_PROGRESS in Chromium.
                    if (dl.state != 0) return;
                    if (!isHttpOrHttps(dl.url)) return;
                    if (shouldBypassBrowserAuthDownload(dl.url, dl.cookie)) {
                        Log.i(TAG, "Bypassing authenticated browser download (let browser handle session): "
                                + summarizeUri(dl.url));
                        return;
                    }
                    if (!TextUtils.isEmpty(dl.guid) && !sHandedOffGuids.add(dl.guid)) {
                        cancelChromeDownload(item, info, dl.guid);
                        param.setResult(null);
                        return;
                    }
                    if (!markUrlRecent(dl.url)) {
                        cancelChromeDownload(item, info, dl.guid);
                        param.setResult(null);
                        return;
                    }

                    // Cancel Chrome's internal download via OfflineContentAggregatorBridge so Chrome
                    // stops downloading in parallel and never creates duplicate files or 429 load.
                    cancelChromeDownload(item, info, dl.guid);
                    boolean handedOff = submitHttpToUnduhd(
                            dl.url, dl.fileName, dl.referrer, dl.cookie, dl.userAgent);
                    if (handedOff) {
                        Log.i(TAG, "Offloaded Chrome download to unduhd: "
                                + dl.fileName + " (" + summarizeUri(dl.url) + ")");
                        notifyLaras(ActivityThread.currentApplication());
                        param.setResult(null);
                    } else if (!TextUtils.isEmpty(dl.guid)) {
                        sHandedOffGuids.remove(dl.guid);
                    }
                }
            };
            XposedBridge.hookAllMethods(dmsCls, "onDownloadItemCreated", itemHook);
            XposedBridge.hookAllMethods(dmsCls, "onDownloadItemUpdated", itemHook);

            // 2. Also intercept DownloadController.enqueueAndroidDownloadManagerRequest(...)
            Class<?> ctrlCls = XposedHelpers.findClassIfExists(CLS_DOWNLOAD_CTRL, cl);
            if (ctrlCls != null) {
                XposedBridge.hookAllMethods(ctrlCls, "enqueueAndroidDownloadManagerRequest", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        if (!isBrowserHookEnabled()) return;
                        if (param.args == null || param.args.length < 4) return;
                        String url = extractGurlSpec(param.args[0]);
                        String userAgent = asString(param.args[1]);
                        String fileName = asString(param.args[3]);
                        String cookie = (param.args.length > 4) ? asString(param.args[4]) : "";
                        String referrer = (param.args.length > 5) ? extractGurlSpec(param.args[5]) : "";
                        if (!isHttpOrHttps(url)) return;
                        if (shouldBypassBrowserAuthDownload(url, cookie)) {
                            Log.i(TAG, "Bypassing authenticated enqueueRequest (let browser handle session): "
                                    + summarizeUri(url));
                            return;
                        }
                        if (!markUrlRecent(url)) {
                            param.setResult(null);
                            return;
                        }
                        if (submitHttpToUnduhd(url, fileName, referrer, cookie, userAgent)) {
                            Log.i(TAG, "Offloaded Chrome enqueueRequest to unduhd: " + summarizeUri(url));
                            notifyLaras(ActivityThread.currentApplication());
                            param.setResult(null);
                        }
                    }
                });
            }

            Log.i(TAG, "Installed Chromium DownloadManagerService hooks");
            return true;
        } catch (Throwable t) {
            sChromeHooksInstalled.set(false);
            Log.w(TAG, "Failed installing Chromium download hooks (fail-closed)", t);
            return false;
        }
    }

    private static boolean markUrlRecent(String url) {
        if (TextUtils.isEmpty(url)) return true;
        long now = System.currentTimeMillis();
        synchronized (sRecentUrls) {
            Long prev = sRecentUrls.get(url);
            if (prev != null && (now - prev) < URL_DEDUP_WINDOW_MS) {
                return false;
            }
            sRecentUrls.put(url, now);
            return true;
        }
    }

    private static boolean readSecureBool(String secureKey, String propKey, boolean def) {
        try {
            android.app.Application app = android.app.ActivityThread.currentApplication();
            if (app != null && app.getContentResolver() != null) {
                int v = android.provider.Settings.Secure.getInt(app.getContentResolver(), secureKey, -1);
                if (v != -1) return v != 0;
            }
        } catch (Throwable ignored) {
        }
        return SystemProperties.getBoolean(propKey, def);
    }

    private static int readSecureInt(String secureKey, String propKey, int def) {
        try {
            android.app.Application app = android.app.ActivityThread.currentApplication();
            if (app != null && app.getContentResolver() != null) {
                int v = android.provider.Settings.Secure.getInt(app.getContentResolver(), secureKey, -1);
                if (v != -1) return v;
            }
        } catch (Throwable ignored) {
        }
        return SystemProperties.getInt(propKey, def);
    }

    private static boolean isBrowserHookEnabled() {
        return readSecureBool("yasvara_unduh_enabled", PROP_ENABLED, true)
                && readSecureBool("yasvara_unduh_browser_hook", PROP_BROWSER_HOOK, true);
    }

    private static boolean isHttpOrHttps(String uri) {
        if (TextUtils.isEmpty(uri)) return false;
        String lower = uri.toLowerCase();
        return lower.startsWith("http://") || lower.startsWith("https://");
    }

    private static boolean isTorrentOrMagnet(String uri) {
        if (TextUtils.isEmpty(uri)) return false;
        String lower = uri.toLowerCase();
        if (lower.startsWith("magnet:?")) return true;
        int q = lower.indexOf('?');
        String path = (q >= 0) ? lower.substring(0, q) : lower;
        return path.endsWith(".torrent");
    }

    private static Object extractDownloadInfo(Object item, Class<?> infoCls) {
        try {
            for (Field f : item.getClass().getDeclaredFields()) {
                if (infoCls.isAssignableFrom(f.getType())) {
                    f.setAccessible(true);
                    return f.get(item);
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static CapturedDownload readDownloadInfoFields(Object info) {
        if (info == null) return null;
        try {
            Class<?> cls = info.getClass();
            String url = extractGurlSpec(getFieldSafe(cls, info, "a"));
            String userAgent = asString(getFieldSafe(cls, info, "b"));
            String mimeType = asString(getFieldSafe(cls, info, "c"));
            String cookie = asString(getFieldSafe(cls, info, "d"));
            String fileName = asString(getFieldSafe(cls, info, "e"));
            String referrer = extractGurlSpec(getFieldSafe(cls, info, "h"));
            String guid = asString(getFieldSafe(cls, info, "k"));
            Object otrProfileId = getFieldSafe(cls, info, "o");
            Object stateObj = getFieldSafe(cls, info, "p");
            int state = (stateObj instanceof Integer) ? (Integer) stateObj : -1;

            // Structural fallback if a future Chromium build renames fields.
            if (TextUtils.isEmpty(url)) {
                for (Field f : cls.getDeclaredFields()) {
                    if (f.getType().getName().endsWith(".GURL")) {
                        f.setAccessible(true);
                        String candidate = extractGurlSpec(f.get(info));
                        if (isHttpOrHttps(candidate)) {
                            url = candidate;
                            break;
                        }
                    }
                }
            }
            if (otrProfileId == null) {
                for (Field f : cls.getDeclaredFields()) {
                    if (f.getType().getName().equals(CLS_OTR_PROFILE_ID)) {
                        f.setAccessible(true);
                        otrProfileId = f.get(info);
                        break;
                    }
                }
            }
            if (TextUtils.isEmpty(url)) return null;
            return new CapturedDownload(
                    guid, fileName, url, mimeType, cookie, userAgent, otrProfileId, state, referrer);
        } catch (Throwable t) {
            Log.d(TAG, "Failed reading DownloadInfo fields: " + t.getMessage());
            return null;
        }
    }

    private static Object getFieldSafe(Class<?> cls, Object obj, String name) {
        try {
            Field f = cls.getDeclaredField(name);
            f.setAccessible(true);
            return f.get(obj);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String extractGurlSpec(Object gurl) {
        if (gurl == null) return "";
        if (gurl instanceof String) return (String) gurl;
        try {
            Method m = gurl.getClass().getMethod("getSpec");
            Object res = m.invoke(gurl);
            if (res instanceof String) return (String) res;
        } catch (Throwable ignored) {
        }
        try {
            for (Field f : gurl.getClass().getDeclaredFields()) {
                if (f.getType() == String.class) {
                    f.setAccessible(true);
                    Object v = f.get(gurl);
                    if (v instanceof String && !((String) v).isEmpty()) {
                        return (String) v;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static Object extractFieldOfType(Object obj, Class<?> targetType) {
        if (obj == null || targetType == null) return null;
        try {
            for (Field f : obj.getClass().getDeclaredFields()) {
                if (targetType.isAssignableFrom(f.getType())) {
                    f.setAccessible(true);
                    Object v = f.get(obj);
                    if (v != null) return v;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static void cancelChromeDownload(Object item, Object info, final String guid) {
        final Object bridge = sAggregatorBridge;
        final Method cancelMethod = sCancelMethod;
        final Class<?> contentIdCls = sContentIdClass;
        if (bridge == null || cancelMethod == null || contentIdCls == null) {
            Log.w(TAG, "Cannot cancel Chrome download guid=" + guid
                    + " (bridge=" + (bridge != null) + ", cancel=" + (cancelMethod != null) + ")");
            return;
        }
        Object cid = extractFieldOfType(item, contentIdCls);
        if (cid == null) {
            cid = extractFieldOfType(info, contentIdCls);
        }
        if (cid == null) {
            Log.w(TAG, "Cannot cancel Chrome download guid=" + guid + " (ContentId not found)");
            return;
        }
        final Object contentId = cid;
        // Post on the main looper so C++ DownloadManagerImpl::OnDownloadCreated finishes cleanly
        // before CancelDownload tears down the native DownloadItem (avoids re-entrancy).
        new Handler(Looper.getMainLooper()).post(() -> {
            try {
                cancelMethod.invoke(bridge, contentId);
                Log.i(TAG, "Canceled Chrome internal download guid=" + guid
                        + " via OfflineContentAggregatorBridge." + cancelMethod.getName());
            } catch (Throwable t) {
                Log.w(TAG, "Failed to cancel Chrome download guid=" + guid, t);
            }
        });
    }

    private static boolean submitHttpToUnduhd(
            String url, String fileName, String referrer, String cookie, String userAgent) {
        int segs = Math.max(1, Math.min(16, readSecureInt("yasvara_unduh_segments", PROP_SEGMENTS, 8)));
        File dlDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        if (dlDir == null) dlDir = new File("/sdcard/Download");
        if (!dlDir.exists()) dlDir.mkdirs();

        String cleanName = deriveFileName(fileName, url);
        File outFile = uniqueFile(dlDir, cleanName);

        StringBuilder cmd = new StringBuilder(256);
        cmd.append("START ").append(segs).append(' ')
                .append(sanitize(url)).append('\t')
                .append(sanitize(outFile.getAbsolutePath()));

        boolean isPresigned = isPresignedCloudUrl(url);
        if (!isPresigned && !TextUtils.isEmpty(referrer)) {
            cmd.append("\tReferer: ").append(sanitize(referrer));
        }
        if (!isPresigned && !TextUtils.isEmpty(cookie)) {
            cmd.append("\tCookie: ").append(sanitize(cookie));
        }
        if (!TextUtils.isEmpty(userAgent)) {
            cmd.append("\tUser-Agent: ").append(sanitize(userAgent));
        }
        cmd.append('\n');
        return sendToUnduhd(cmd.toString());
    }

    private static boolean submitTorrentToUnduhd(String uri) {
        int segs = Math.max(1, Math.min(16, readSecureInt("yasvara_unduh_segments", PROP_SEGMENTS, 8)));
        File dlDir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        String outDir = (dlDir != null) ? dlDir.getAbsolutePath() : "/sdcard/Download";
        String cmd = "START " + segs + " " + sanitize(uri) + "\t" + sanitize(outDir) + "\n";
        return sendToUnduhd(cmd);
    }

    private static boolean sendToUnduhd(String cmd) {
        LocalSocket sock = new LocalSocket();
        try {
            sock.connect(new LocalSocketAddress(SOCKET_NAME, LocalSocketAddress.Namespace.RESERVED));
            sock.setSoTimeout(3_000);
            BufferedWriter w = new BufferedWriter(
                    new OutputStreamWriter(sock.getOutputStream(), StandardCharsets.UTF_8));
            BufferedReader r = new BufferedReader(
                    new InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8));
            w.write(cmd);
            w.flush();
            String resp = r.readLine();
            return resp != null && resp.contains("\"ok\":true");
        } catch (IOException e) {
            Log.d(TAG, "unduhd socket unavailable for browser handoff: " + e.getMessage());
            return false;
        } finally {
            try {
                sock.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void notifyLaras(Object ctxObj) {
        try {
            if (ctxObj instanceof Context) {
                Intent wakeup = new Intent("org.yasvara.laras.action.UNDUH_NOTIFY_START");
                wakeup.setPackage("org.yasvara.laras");
                ((Context) ctxObj).sendBroadcast(wakeup);
            }
        } catch (Throwable t) {
            Log.d(TAG, "Failed to notify Laras progress service: " + t.getMessage());
        }
    }

    private static boolean shouldBypassBrowserAuthDownload(String url, String cookie) {
        if (TextUtils.isEmpty(url)) return false;
        String lower = url.toLowerCase();
        // Extract host between "://" and next '/' or '?'
        int schemeEnd = lower.indexOf("://");
        if (schemeEnd < 0) return false;
        int hostStart = schemeEnd + 3;
        int hostEnd = lower.length();
        int slash = lower.indexOf('/', hostStart);
        int q = lower.indexOf('?', hostStart);
        if (slash >= 0 && slash < hostEnd) hostEnd = slash;
        if (q >= 0 && q < hostEnd) hostEnd = q;
        String host = lower.substring(hostStart, hostEnd);
        int colon = host.indexOf(':');
        if (colon >= 0) host = host.substring(0, colon);

        // Google Drive / Docs / Classroom / Gmail / OneDrive / SharePoint downloads rely on
        // browser-managed OAuth / partitioned session cookies and multi-domain auth redirects.
        // Without full browser cookie jar, unduhd receives a "Sign-in" HTML page named "download".
        if (host.equals("drive.usercontent.google.com")
                || host.equals("drive.google.com")
                || host.equals("docs.google.com")
                || host.equals("classroom.google.com")
                || host.equals("mail.google.com")
                || host.equals("accounts.google.com")
                || host.endsWith(".googleusercontent.com")
                || host.equals("onedrive.live.com")
                || host.endsWith(".sharepoint.com")) {
            return true;
        }
        // Any Google-style authenticated download URL with authuser= when no cookie is available.
        if (TextUtils.isEmpty(cookie) && lower.contains("authuser=")) {
            return true;
        }
        return false;
    }

    private static boolean isPresignedCloudUrl(String url) {
        if (TextUtils.isEmpty(url)) return false;
        int q = url.indexOf('?');
        if (q < 0) return false;
        String query = url.substring(q + 1);
        return query.contains("X-Amz-Signature=")
                || query.contains("x-amz-signature=")
                || (query.contains("sig=") && (query.contains("se=") || query.contains("sv=")));
    }

    private static String extractDispositionFileName(String url) {
        if (TextUtils.isEmpty(url)) return "";
        int q = url.indexOf('?');
        if (q < 0) return "";
        String query = url.substring(q + 1);
        int hash = query.indexOf('#');
        if (hash >= 0) query = query.substring(0, hash);
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            String k = pair.substring(0, eq);
            if (!"rscd".equalsIgnoreCase(k) && !"response-content-disposition".equalsIgnoreCase(k)) {
                continue;
            }
            String v = pair.substring(eq + 1);
            try {
                v = URLDecoder.decode(v, "UTF-8");
            } catch (Throwable ignored) {
            }
            String extName = "";
            String plainName = "";
            for (String part : v.split(";")) {
                String p = part.trim();
                int peq = p.indexOf('=');
                if (peq <= 0) continue;
                String pk = p.substring(0, peq).trim();
                String pv = p.substring(peq + 1).trim();
                if ("filename*".equalsIgnoreCase(pk)) {
                    if (pv.startsWith("\"") && pv.endsWith("\"") && pv.length() >= 2) {
                        pv = pv.substring(1, pv.length() - 1);
                    }
                    int qq = pv.indexOf("''");
                    if (qq >= 0) pv = pv.substring(qq + 2);
                    try {
                        pv = URLDecoder.decode(pv, "UTF-8");
                    } catch (Throwable ignored) {
                    }
                    extName = pv;
                } else if ("filename".equalsIgnoreCase(pk)) {
                    if (pv.startsWith("\"") && pv.endsWith("\"") && pv.length() >= 2) {
                        pv = pv.substring(1, pv.length() - 1);
                    }
                    plainName = pv;
                }
            }
            String found = !extName.isEmpty() ? extName : plainName;
            if (!found.isEmpty()) return found;
        }
        return "";
    }

    private static boolean looksLikeRandomHash(String name) {
        if (TextUtils.isEmpty(name)) return true;
        int dot = name.lastIndexOf('.');
        String stem = (dot > 0) ? name.substring(0, dot) : name;
        if (dot <= 0 && stem.length() >= 16) {
            for (int i = 0; i < stem.length(); i++) {
                char c = stem.charAt(i);
                boolean hexOrSep = (c >= '0' && c <= '9')
                        || (c >= 'a' && c <= 'f')
                        || (c >= 'A' && c <= 'F')
                        || c == '-' || c == '_';
                if (!hexOrSep) return false;
            }
            return true;
        }
        return false;
    }

    private static String deriveFileName(String hint, String url) {
        String candidate = !TextUtils.isEmpty(hint) ? hint.trim() : "";
        String queryDisp = extractDispositionFileName(url);
        if (!TextUtils.isEmpty(queryDisp)
                && (candidate.isEmpty() || looksLikeRandomHash(candidate))) {
            candidate = queryDisp;
        }
        if (candidate.isEmpty() && !TextUtils.isEmpty(url)) {
            String noQuery = url.split("[?#]", 2)[0];
            int slash = noQuery.lastIndexOf('/');
            if (slash >= 0 && slash + 1 < noQuery.length()) {
                candidate = noQuery.substring(slash + 1);
            }
        }
        try {
            candidate = URLDecoder.decode(candidate, "UTF-8");
        } catch (Throwable ignored) {
        }
        int slash = Math.max(candidate.lastIndexOf('/'), candidate.lastIndexOf('\\'));
        if (slash >= 0 && slash + 1 < candidate.length()) {
            candidate = candidate.substring(slash + 1);
        }
        candidate = candidate.replaceAll("[^A-Za-z0-9._ -]", "_").trim();
        if (candidate.isEmpty() || ".".equals(candidate) || "..".equals(candidate)) {
            return "unduh_" + System.currentTimeMillis() + ".bin";
        }
        return candidate;
    }

    private static File uniqueFile(File dir, String name) {
        File f = new File(dir, name);
        if (!f.exists()) return f;
        int dot = name.lastIndexOf('.');
        String base = (dot > 0) ? name.substring(0, dot) : name;
        String ext = (dot > 0) ? name.substring(dot) : "";
        for (int i = 1; i <= 999; i++) {
            f = new File(dir, base + "_" + i + ext);
            if (!f.exists()) return f;
        }
        return new File(dir, base + "_" + System.currentTimeMillis() + ext);
    }

    private static String asString(Object o) {
        return (o instanceof String) ? (String) o : "";
    }

    private static String sanitize(String s) {
        return s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ');
    }

    private static String summarizeUri(String s) {
        return s.length() > 64 ? s.substring(0, 64) + "..." : s;
    }
}
