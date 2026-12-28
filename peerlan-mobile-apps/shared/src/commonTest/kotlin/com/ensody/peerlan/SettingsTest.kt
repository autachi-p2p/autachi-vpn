package com.ensody.peerlan

import kotlin.test.Test
import kotlin.test.assertEquals

class SettingsTest {
    @Test
    fun portSpecsAreSplitIntoTheirParts() {
        val cases = mapOf(
            "" to PortSpec("", PortProtocol.Both, PortTarget.Normal),
            "80" to PortSpec("80", PortProtocol.Both, PortTarget.Normal),
            "8000-9000/udp" to PortSpec("8000-9000", PortProtocol.Udp, PortTarget.Normal),
            "80/localhost_v6" to PortSpec("80", PortProtocol.Both, PortTarget.LocalhostV6),
            "80/tcp/localhost_v4" to PortSpec("80", PortProtocol.Tcp, PortTarget.LocalhostV4),
        )
        for ((spec, expected) in cases) {
            assertEquals(expected, PortSpec.parse(spec), spec)
            assertEquals(spec, expected.toString(), spec)
        }
    }
}
