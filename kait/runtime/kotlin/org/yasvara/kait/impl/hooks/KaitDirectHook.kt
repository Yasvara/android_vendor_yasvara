// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

package org.yasvara.kait.impl.hooks

import io.github.libxposed.api.error.HookFailedError
import java.lang.reflect.Executable
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.concurrent.atomic.AtomicBoolean
import org.yasvara.kait.nativebridge.HookBridge

/**
 * Zero-overhead typed direct hook API for Yasvara-internal modules (Ketik, Unduh, Translator,
 * FrameFX, etc.).
 *
 * Bypasses `libkait_dex`, `KaitNativeHooker`, `ThreadLocal`, `Chain`, `Object[]`, and primitive
 * boxing by wiring `art_quick_kait_trampoline` directly to a caller-supplied `@JvmStatic` [hook]
 * method with matching parameter and return types.
 *
 * - **Static targets**: call [backup] directly via `invoke-static` inside [hook] (~3–5 ns total).
 * - **Instance targets**: entry into [hook] is zero-boxing direct; invoke the original via
 *   [DirectHookHandle.invoke0]/[invoke1]/[invoke2]/[invokeDirect] (`@FastNative` ABI v3).
 */
object KaitDirectHook {

    class DirectHookHandle internal constructor(
        val target: Executable,
        val backup: Method,
        @JvmField val backupArtMethod: Long,
    ) {
        private val active = AtomicBoolean(true)

        val isLive: Boolean
            get() = active.get()

        fun invoke0(thisObject: Any?): Any? = HookBridge.invokeBackup0(backupArtMethod, thisObject)

        fun invoke1(thisObject: Any?, arg0: Any?): Any? =
            HookBridge.invokeBackup1(backupArtMethod, thisObject, arg0)

        fun invoke2(thisObject: Any?, arg0: Any?, arg1: Any?): Any? =
            HookBridge.invokeBackup2(backupArtMethod, thisObject, arg0, arg1)

        fun invokeDirect(thisObject: Any?, args: Array<Any?>?): Any? =
            HookBridge.invokeBackupDirect(backupArtMethod, thisObject, args)

        fun unhook(): Boolean {
            if (!active.compareAndSet(true, false)) return false
            return HookBridge.unhookDirect(target, backup)
        }
    }

    @JvmStatic
    fun install(target: Executable, hook: Method, backup: Method): DirectHookHandle {
        require(!Modifier.isAbstract(target.modifiers)) {
            "$target is abstract and cannot be directly hooked."
        }
        require(Modifier.isStatic(hook.modifiers) && Modifier.isStatic(backup.modifiers)) {
            "Direct hook and backup methods must both be @JvmStatic."
        }
        val backupPtr = HookBridge.hookDirect(target, hook, backup)
        if (backupPtr == 0L) {
            throw HookFailedError("Direct hook failed for $target (signature mismatch or already hooked)")
        }
        return DirectHookHandle(target, backup, backupPtr)
    }
}
