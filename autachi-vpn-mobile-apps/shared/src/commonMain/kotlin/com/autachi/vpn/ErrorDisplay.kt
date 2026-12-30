package com.autachi.vpn

import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.ProvidableCompositionLocal
import androidx.compose.runtime.compositionLocalOf
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** Displays error events to the user (e.g. a snackbar). */
public interface ErrorDisplay {
    public fun showError(message: String)
}

/**
 * The current [ErrorDisplay] for error events raised by ViewModels.  Provided
 * by the app's root UI (e.g. via a [SnackbarErrorDisplay]).
 */
public val LocalErrorDisplay: ProvidableCompositionLocal<ErrorDisplay> =
    compositionLocalOf { error("LocalErrorDisplay not provided") }

/** [ErrorDisplay] backed by a Material3 [SnackbarHostState]. */
public class SnackbarErrorDisplay(
    private val snackbarHostState: SnackbarHostState,
    private val scope: CoroutineScope,
) : ErrorDisplay {
    override fun showError(message: String) {
        scope.launch { snackbarHostState.showSnackbar(message, duration = SnackbarDuration.Long) }
    }
}
