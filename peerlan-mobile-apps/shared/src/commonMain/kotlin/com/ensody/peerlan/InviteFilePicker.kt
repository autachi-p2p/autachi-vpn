package com.ensody.peerlan

import androidx.compose.runtime.Composable

/**
 * Returns a function that opens the platform's document picker and reports the
 * selected file's UTF-8 text.  Cancelling the picker is not an error.
 */
@Composable
public expect fun rememberInviteFilePicker(
    onError: (Throwable) -> Unit,
    onPicked: (String) -> Unit,
): () -> Unit
