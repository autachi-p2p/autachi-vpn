package com.autachi.vpn

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NetworkTest {
    @Test
    fun parsesZoneList() {
        val zones = parseNetworkResponse(
            """
            {
              "ok": true,
              "zones": [
                {
                  "root": "abc123",
                  "domain": "mymesh.vpn",
                  "validNow": true,
                  "validUntil": "2027-01-01T00:00:00Z",
                  "open": false,
                  "servers": ["nas.mymesh.vpn"],
                  "serverWithoutPorts": true,
                  "memberCount": 3
                }
              ]
            }
            """.trimIndent(),
        ).networkList()

        assertEquals(1, zones.size)
        with(zones.single()) {
            assertEquals("abc123", root)
            assertEquals("mymesh.vpn", domain)
            assertEquals("2027-01-01T00:00:00Z", validUntil)
            assertEquals(listOf("nas.mymesh.vpn"), servers)
            assertTrue(serverWithoutPorts)
            assertNull(signingValidUntil)
        }
    }

    @Test
    fun errorEnvelopeThrowsItsMessage() {
        val error = assertFailsWith<VpnNetworkException> {
            parseNetworkResponse("""{"ok":false,"error":"invalid profile"}""").networkList()
        }
        assertEquals("invalid profile", error.message)
    }
}
