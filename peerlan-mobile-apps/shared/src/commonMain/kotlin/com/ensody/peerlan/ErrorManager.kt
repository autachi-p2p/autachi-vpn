package com.ensody.peerlan

public object ErrorManager {
    public fun mapError(e: Throwable): String = e.message ?: e.toString()
}
