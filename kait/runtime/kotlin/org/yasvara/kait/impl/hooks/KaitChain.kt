// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: GPL-3.0-or-later

package org.yasvara.kait.impl.hooks

import io.github.libxposed.api.XposedInterface.Chain
import io.github.libxposed.api.XposedInterface.ExceptionMode
import io.github.libxposed.api.XposedInterface.Hooker
import java.lang.reflect.Executable
import java.util.Arrays
import java.util.Collections
import org.yasvara.kait.util.Utils

/**
 * An immutable registered hook configuration, stored natively by [HookBridge] and referenced by
 * [HookSnapshot] instances published onto [KaitNativeHooker.snapshot].
 *
 * Because this record is immutable, replacing a hook swaps the record inside a newly published
 * [HookSnapshot] so calls already in flight keep running the record they started with.
 */
class KaitHookRecord(
    val hooker: Hooker,
    val priority: Int,
    val exceptionMode: ExceptionMode,
    val id: String?,
)

/**
 * Lightweight single-hook [Chain] for the dominant case (1 modern hook, 0 legacy hooks).
 *
 * Calls [KaitNativeHooker.invokeOriginalSafely] directly without allocating a terminal closure
 * or a second recursive [KaitChain] node, while preserving 100% identical [ExceptionMode] semantics.
 */
internal class SingleModernChain(
    private var executable: Executable,
    private var thisObj: Any?,
    private var args: Array<Any?>,
    private var owner: KaitNativeHooker<*>,
) : Chain {

    // -1 = array mode (`args`), 0 = zero args, 1 = inline `arg0`, 2 = inline `arg0, arg1`
    private var argc: Int = -1
    private var arg0: Any? = null
    private var arg1: Any? = null

    internal var inUse: Boolean = true
    internal var proceedCalled: Boolean = false
        private set

    internal var downstreamResult: Any? = null
    internal var downstreamThrowable: Throwable? = null

    internal fun reset(
        executable: Executable,
        thisObj: Any?,
        args: Array<Any?>,
        owner: KaitNativeHooker<*>,
    ) {
        this.executable = executable
        this.thisObj = thisObj
        this.args = args
        this.argc = if (args.isEmpty()) 0 else -1
        this.arg0 = null
        this.arg1 = null
        this.owner = owner
        this.inUse = true
        this.proceedCalled = false
        this.downstreamResult = null
        this.downstreamThrowable = null
    }

    internal fun reset0(executable: Executable, thisObj: Any?, owner: KaitNativeHooker<*>) {
        this.executable = executable
        this.thisObj = thisObj
        this.args = KaitNativeHooker.EMPTY_ARGS
        this.argc = 0
        this.arg0 = null
        this.arg1 = null
        this.owner = owner
        this.inUse = true
        this.proceedCalled = false
        this.downstreamResult = null
        this.downstreamThrowable = null
    }

    internal fun reset1(
        executable: Executable,
        thisObj: Any?,
        arg0: Any?,
        owner: KaitNativeHooker<*>,
    ) {
        this.executable = executable
        this.thisObj = thisObj
        this.args = KaitNativeHooker.EMPTY_ARGS
        this.argc = 1
        this.arg0 = arg0
        this.arg1 = null
        this.owner = owner
        this.inUse = true
        this.proceedCalled = false
        this.downstreamResult = null
        this.downstreamThrowable = null
    }

    internal fun reset2(
        executable: Executable,
        thisObj: Any?,
        arg0: Any?,
        arg1: Any?,
        owner: KaitNativeHooker<*>,
    ) {
        this.executable = executable
        this.thisObj = thisObj
        this.args = KaitNativeHooker.EMPTY_ARGS
        this.argc = 2
        this.arg0 = arg0
        this.arg1 = arg1
        this.owner = owner
        this.inUse = true
        this.proceedCalled = false
        this.downstreamResult = null
        this.downstreamThrowable = null
    }

    internal fun release() {
        this.thisObj = null
        this.args = KaitNativeHooker.EMPTY_ARGS
        this.argc = 0
        this.arg0 = null
        this.arg1 = null
        this.downstreamResult = null
        this.downstreamThrowable = null
        this.inUse = false
    }

    override fun getExecutable(): Executable = executable

    override fun getThisObject(): Any? = thisObj

    override fun getArgs(): List<Any?> =
        when (argc) {
            0 -> Collections.emptyList()
            1 -> Collections.singletonList(arg0)
            2 -> Collections.unmodifiableList(Arrays.asList(arg0, arg1))
            else ->
                if (args.isEmpty()) Collections.emptyList()
                else Collections.unmodifiableList(args.asList())
        }

    override fun getArg(index: Int): Any? =
        when (argc) {
            0 -> throw IndexOutOfBoundsException("Index $index out of bounds for length 0")
            1 ->
                if (index == 0) arg0
                else throw IndexOutOfBoundsException("Index $index out of bounds for length 1")
            2 ->
                when (index) {
                    0 -> arg0
                    1 -> arg1
                    else -> throw IndexOutOfBoundsException("Index $index out of bounds for length 2")
                }
            else -> args[index]
        }

    override fun proceed(): Any? = invokeOriginalSameArgs(thisObj)

    override fun proceed(currentArgs: Array<Any?>): Any? = invokeOriginal(thisObj, currentArgs)

    override fun proceedWith(thisObject: Any): Any? = invokeOriginalSameArgs(thisObject)

    override fun proceedWith(thisObject: Any, currentArgs: Array<Any?>): Any? =
        invokeOriginal(thisObject, currentArgs)

    internal fun invokeOriginalSameArgs(thisObject: Any?): Any? {
        proceedCalled = true
        return try {
            val result =
                when (argc) {
                    0 -> owner.invokeOriginal0Safely(thisObject)
                    1 -> owner.invokeOriginal1Safely(thisObject, arg0)
                    2 -> owner.invokeOriginal2Safely(thisObject, arg0, arg1)
                    else -> owner.invokeOriginalSafely(thisObject, args)
                }
            downstreamResult = result
            downstreamThrowable = null
            result
        } catch (t: Throwable) {
            downstreamResult = null
            downstreamThrowable = t
            throw t
        }
    }

    internal fun invokeOriginal(thisObject: Any?, currentArgs: Array<Any?>): Any? {
        proceedCalled = true
        return try {
            val result = owner.invokeOriginalSafely(thisObject, currentArgs)
            downstreamResult = result
            downstreamThrowable = null
            result
        } catch (t: Throwable) {
            downstreamResult = null
            downstreamThrowable = t
            throw t
        }
    }
}

/**
 * Core interceptor chain engine. Manages multi-hook execution and enforces [ExceptionMode]
 * protections (`PROTECTIVE` vs `PASSTHROUGH`).
 */
class KaitChain(
    private val executable: Executable,
    private val thisObj: Any?,
    private val args: Array<Any?>,
    private val hooks: Array<KaitHookRecord>,
    private val hookIndex: Int,
    private val terminal: (thisObj: Any?, args: Array<Any?>) -> Any?,
) : Chain {

    // Tracks if this specific chain node has forwarded execution downstream
    internal var proceedCalled: Boolean = false
        private set

    // Stores the actual result/exception from the rest of the chain/original method
    internal var downstreamResult: Any? = null
    internal var downstreamThrowable: Throwable? = null

    override fun getExecutable(): Executable = executable

    override fun getThisObject(): Any? = thisObj

    override fun getArgs(): List<Any?> =
        if (args.isEmpty()) Collections.emptyList()
        else Collections.unmodifiableList(args.asList())

    override fun getArg(index: Int): Any? = args[index]

    override fun proceed(): Any? = internalProceed(thisObj, args)

    override fun proceed(currentArgs: Array<Any?>): Any? = internalProceed(thisObj, currentArgs)

    override fun proceedWith(thisObject: Any): Any? = internalProceed(thisObject, args)

    override fun proceedWith(thisObject: Any, currentArgs: Array<Any?>): Any? =
        internalProceed(thisObject, currentArgs)

    private fun internalProceed(thisObject: Any?, currentArgs: Array<Any?>): Any? {
        proceedCalled = true

        // Reached the end of the modern hooks; trigger the original executable (and legacy hooks)
        if (hookIndex >= hooks.size) {
            return executeDownstream { terminal(thisObject, currentArgs) }
        }

        val record = hooks[hookIndex]
        val hooker = record.hooker
        val exceptionMode = record.exceptionMode
        val nextChain =
            KaitChain(executable, thisObject, currentArgs, hooks, hookIndex + 1, terminal)

        return try {
            executeDownstream { hooker.intercept(nextChain) }
        } catch (t: Throwable) {
            executeDownstream {
                handleInterceptorException(
                    t,
                    hooker,
                    exceptionMode,
                    nextChain,
                    thisObject,
                    currentArgs,
                )
            }
        }
    }

    /**
     * Executes the block and caches the downstream state so parent chains can recover it if the
     * current interceptor crashes during post-processing.
     */
    private inline fun executeDownstream(block: () -> Any?): Any? {
        return try {
            val result = block()
            downstreamResult = result
            downstreamThrowable = null
            result
        } catch (t: Throwable) {
            downstreamResult = null
            downstreamThrowable = t
            throw t
        }
    }

    /** Handles exceptions thrown by a hooker according to its [ExceptionMode]. */
    private fun handleInterceptorException(
        t: Throwable,
        hooker: Hooker,
        exceptionMode: ExceptionMode,
        nextChain: KaitChain,
        recoveryThis: Any?,
        recoveryArgs: Array<Any?>,
    ): Any? {
        // Check if the exception originated from downstream (lower hooks or original method)
        if (nextChain.proceedCalled && t === nextChain.downstreamThrowable) {
            throw t
        }

        // Passthrough mode does not rescue the process from hooker crashes
        if (exceptionMode == ExceptionMode.PASSTHROUGH) {
            throw t
        }

        val hookerName = hooker.javaClass.name
        if (!nextChain.proceedCalled) {
            // Crash occurred before calling proceed(); skip hooker and continue the chain
            Utils.logD("Hooker [$hookerName] crashed before proceed. Skipping.", t)
            return nextChain.internalProceed(recoveryThis, recoveryArgs)
        } else {
            // Crash occurred after calling proceed(); suppress and restore downstream state
            Utils.logD("Hooker [$hookerName] crashed after proceed. Restoring state.", t)
            nextChain.downstreamThrowable?.let { throw it }
            return nextChain.downstreamResult
        }
    }
}
