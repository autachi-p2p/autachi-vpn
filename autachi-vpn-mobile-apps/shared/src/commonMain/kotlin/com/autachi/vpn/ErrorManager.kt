package com.autachi.vpn

public object ErrorManager {
    public fun mapError(e: Throwable): String = e.message ?: e.toString()
}
