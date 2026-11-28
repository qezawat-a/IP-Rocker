package com.qezawat.iprocker.data

import android.content.Context
import android.util.Log
import kotlinx.serialization.Serializable
import java.io.File

/**
 * Keeps the last scan on disk so leaving the app, or Android killing the
 * process in the background, never loses what was found.
 */
class ResultStore(context: Context) {

    @Serializable
    data class Saved(
        val liveHits: List<Candidate> = emptyList(),
        val report: ScanReport? = null,
        /** True once the scan reached its end; false means it was cut short. */
        val finished: Boolean = false,
        val savedAtMs: Long = 0,
    )

    private val file = File(context.filesDir, "last_scan.json")
    private val lock = Any()

    fun load(): Saved? = synchronized(lock) {
        if (!file.exists()) return null
        runCatching { IPRockerJson.decodeFromString<Saved>(file.readText()) }
            .onFailure { Log.w(TAG, "could not read saved scan", it) }
            .getOrNull()
    }

    fun save(saved: Saved) = synchronized(lock) {
        runCatching {
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(IPRockerJson.encodeToString(Saved.serializer(), saved))
            // Atomic swap so a kill mid-write never leaves a corrupt file.
            if (!tmp.renameTo(file)) {
                file.delete()
                tmp.renameTo(file)
            }
        }.onFailure { Log.w(TAG, "could not save scan", it) }
    }

    private companion object {
        const val TAG = "ResultStore"
    }
}
