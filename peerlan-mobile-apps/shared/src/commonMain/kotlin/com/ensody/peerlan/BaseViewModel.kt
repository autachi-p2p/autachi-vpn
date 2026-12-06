package com.ensody.peerlan

import com.ensody.reactivestate.ReactiveViewModel
import kotlinx.coroutines.CoroutineScope

public abstract class BaseViewModel(
    scope: CoroutineScope,
) : ReactiveViewModel(scope)
