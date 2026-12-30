package com.autachi.vpn

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

internal val BackIcon: ImageVector = lineIcon("Back") {
    moveTo(20f, 12f)
    lineTo(4f, 12f)
    moveTo(11f, 5f)
    lineTo(4f, 12f)
    lineTo(11f, 19f)
}

internal val ForwardIcon: ImageVector = lineIcon("Forward") {
    moveTo(9f, 6f)
    lineTo(15f, 12f)
    lineTo(9f, 18f)
}

internal val CloseIcon: ImageVector = lineIcon("Close") {
    moveTo(6f, 6f)
    lineTo(18f, 18f)
    moveTo(18f, 6f)
    lineTo(6f, 18f)
}

private fun lineIcon(name: String, lines: PathBuilder.() -> Unit): ImageVector =
    ImageVector.Builder(name, 24.dp, 24.dp, viewportWidth = 24f, viewportHeight = 24f)
        .path(stroke = SolidColor(Color.Black), strokeLineWidth = 2f, pathBuilder = lines)
        .build()
