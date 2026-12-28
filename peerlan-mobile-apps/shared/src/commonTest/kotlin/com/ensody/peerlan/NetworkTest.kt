package com.ensody.peerlan

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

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
                  "domain": "mymesh.peerlan",
                  "validNow": true,
                  "validUntil": "2027-01-01T00:00:00Z",
                  "open": false,
                  "fullState": true,
                  "usable": true,
                  "memberCount": 3,
                  "seedCount": 2,
                  "recordCount": 5
                }
              ]
            }
            """.trimIndent(),
        ).networkList()

        assertEquals(1, zones.size)
        with(zones.single()) {
            assertEquals("abc123", root)
            assertEquals("mymesh.peerlan", domain)
            assertEquals("2027-01-01T00:00:00Z", validUntil)
            assertEquals(3, memberCount)
            assertEquals(2, seedCount)
            assertEquals(5, recordCount)
            assertNull(signingValidUntil)
        }
    }

    @Test
    fun errorEnvelopeThrowsItsMessage() {
        val error = assertFailsWith<VpnNetworkException> {
            parseNetworkResponse("""{"ok":false,"error":"invalid invite"}""").networkList()
        }
        assertEquals("invalid invite", error.message)
    }
}
