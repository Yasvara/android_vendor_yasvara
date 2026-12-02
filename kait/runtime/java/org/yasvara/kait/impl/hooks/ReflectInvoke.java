/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
package org.yasvara.kait.impl.hooks;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** Passes the argument array straight through; a Kotlin spread would copy it on every call. */
final class ReflectInvoke {
    private ReflectInvoke() {}

    static Object invoke(Method method, Object receiver, Object[] args)
            throws IllegalAccessException, InvocationTargetException {
        return method.invoke(receiver, args);
    }
}
