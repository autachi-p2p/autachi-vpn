package com.ensody.peerlan

import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import com.ensody.reactivestate.ReactiveStateContext
import com.ensody.reactivestate.ReactiveViewModel
import com.ensody.reactivestate.compose.reactiveViewModel
import kotlinx.coroutines.CoroutineScope

/**
 * Creates a [ReactiveViewModel] and routes its error events (raised either
 * directly or via `launch`'s default error handling) to the current
 * [LocalErrorDisplay]. The [provider] should instantiate the object directly.
 */
@Composable
public inline fun <reified VM : ReactiveViewModel> buildViewModel(
    key: String? = null,
    crossinline provider: ReactiveStateContext.() -> VM,
): State<VM> {
    val errorDisplay = LocalErrorDisplay.current
    return reactiveViewModel(
        key = key,
        onError = { e -> errorDisplay.showError(ErrorManager.mapError(e)) },
    ) {
        provider()
    }
}

/**
 * Helper for constructing a CoroutineScope for use with ViewModels.
 *
 * This exists to allow easier customization later (e.g. to inject a screen navigator etc.).
 */
public fun buildViewModelScope(scope: CoroutineScope): CoroutineScope =
    scope
