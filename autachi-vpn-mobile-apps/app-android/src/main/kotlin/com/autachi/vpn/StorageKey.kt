package com.autachi.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The key with which the core encrypts its files, see doc/security.md.
 *
 * It's in a file, encrypted with a key that can't leave the Android Keystore.
 * The Keystore key works without unlocking the phone, because the VPN also
 * starts in the background.
 */
internal object StorageKey {
    private const val FILE_NAME = "storage.key"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val ALIAS = "storage"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val KEY_BYTES = 32
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    /**
     * Only creates a key if there is no file. Any other failure is an
     * exception, because a new key would make the existing data unreadable.
     */
    fun loadOrCreate(context: Context): ByteArray {
        val file = File(context.filesDir, FILE_NAME)
        return try {
            if (file.exists()) decrypt(file.readBytes()) else create(file)
        } catch (e: Exception) {
            throw IllegalStateException("can't open the saved data: ${e.message ?: e}", e)
        }
    }

    private fun decrypt(contents: ByteArray): ByteArray {
        val key = keystoreKey() ?: error("the Android Keystore has lost its key")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, contents, 0, IV_BYTES))
        return cipher.doFinal(contents, IV_BYTES, contents.size - IV_BYTES)
    }

    private fun create(file: File): ByteArray {
        val storageKey = ByteArray(KEY_BYTES).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keystoreKey() ?: createKeystoreKey())
        check(cipher.iv.size == IV_BYTES)
        // Written completely before it gets its name, so it's never half a key.
        val temp = File(file.path + ".tmp")
        FileOutputStream(temp).use {
            it.write(cipher.iv + cipher.doFinal(storageKey))
            it.fd.sync()
        }
        check(temp.renameTo(file)) { "can't save the storage key" }
        return storageKey
    }

    private fun keystoreKey(): SecretKey? {
        val keystore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        return keystore.getKey(ALIAS, null) as SecretKey?
    }

    private fun createKeystoreKey(): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(ALIAS, purposes)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }
}
