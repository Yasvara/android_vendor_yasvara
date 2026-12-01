/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

import java.util.HashMap;
import java.util.Map;

/**
 * Compile-time stub only. The device runs the real framework class inside
 * framework.jar; the host test shadows it with a settable override map.
 */
public final class SystemProperties {
    public static final Map<String, String> OVERRIDE = new HashMap<>();

    private SystemProperties() {}

    public static String get(String key, String def) {
        String value = OVERRIDE.get(key);
        return value != null ? value : def;
    }
}
