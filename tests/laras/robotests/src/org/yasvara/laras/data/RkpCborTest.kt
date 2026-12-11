/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */
package org.yasvara.laras.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import org.yasvara.laras.data.integrity.RkpCbor

class RkpCborTest {
    @Test
    fun map_round_trips() {
        val encoded = RkpCbor.encode(
            linkedMapOf<Any?, Any?>("id" to 42L, "challenge" to byteArrayOf(1, 2)),
        )
        val decoded = RkpCbor.decode(encoded) as Map<*, *>
        assertEquals(42L, decoded["id"])
        assertArrayEquals(byteArrayOf(1, 2), decoded["challenge"] as ByteArray)
    }

    @Test
    fun arrays_and_nested_values_round_trip() {
        val encoded = RkpCbor.encode(listOf(1L, listOf("a"), mapOf(-1L to byteArrayOf(9))))
        val decoded = RkpCbor.decode(encoded) as List<*>
        assertEquals(1L, decoded[0])
        assertEquals("a", (decoded[1] as List<*>)[0])
        val nested = decoded[2] as Map<*, *>
        assertArrayEquals(byteArrayOf(9), nested[-1L] as ByteArray)
    }

    @Test
    fun indefinite_lengths_are_rejected() {
        assertRejected { RkpCbor.decode(byteArrayOf(0x5f)) }
    }

    @Test
    fun trailing_data_is_rejected() {
        assertRejected { RkpCbor.decode(byteArrayOf(0x01, 0x02)) }
    }

    @Test
    fun truncated_input_is_rejected() {
        assertRejected { RkpCbor.decode(byteArrayOf(0x42, 0x01)) }
    }

    private inline fun assertRejected(block: () -> Unit) {
        try {
            block()
            fail("expected the CBOR to be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected: malformed input is refused, never silently truncated.
        }
    }
}
