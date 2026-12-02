package com.qezawat.iprocker.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import com.qezawat.iprocker.data.BlockInfo
import com.qezawat.iprocker.data.Candidate
import com.qezawat.iprocker.data.ScanReport
import com.qezawat.iprocker.data.ScanSettings
import kotlinx.coroutines.flow.StateFlow

/** Which result group the list is showing. */
enum class ResultFilter { USABLE, FLAGGED }

data class UiState(
    val settings: ScanSettings = ScanSettings(),
    val scanning: Boolean = false,
    val phase: String = "idle",
    val tested: Int = 0,
    val total: Int = 0,
    val hits: Int = 0,
    val inFlight: Int = 0,

    /** Candidates streaming in during the probe phase, before rating. */
    val liveHits: List<Candidate> = emptyList(),
    val report: ScanReport? = null,
    val filter: ResultFilter = ResultFilter.USABLE,

    /** A message shown once, then cleared. */
    val message: String? = null,
    /**
     * Why the last scan ended (finished with nothing, failed, stopped). Unlike
     * [message] it stays on screen, so a scan where nothing answered still
     * says so after the snackbar is gone.
     */
    val lastOutcome: String? = null,
    /** Set when a config link was parsed, describing what it changed. */
    val configApplied: String? = null,

    val blockProfile: List<BlockInfo> = emptyList(),

    /** The candidate whose detail sheet is open, or null when none is shown. */
    val selected: Candidate? = null,
) {
    val visibleResults: List<Candidate>
        get() {
            val r = report
            // Use the live, streaming hits while the scan runs and the final
            // report is not ready yet; once the scan ends the authoritative,
            // rated report replaces them. The filter is applied in BOTH phases so
            // the Usable / Rejected chips actually narrow the list live (the
            // chips are shown during scanning too — see FilterRow in ScanScreen),
            // instead of being a no-op until the scan finishes.
            // Once the final report arrives it is authoritative, even when it
            // contains zero retained candidates after Phase 2 eligibility checks.
            // Falling back to liveHits here made rejected provisional results look
            // usable after the scan finished.
            val source = if (r == null) liveHits else if (filter == ResultFilter.FLAGGED && r.answered.isNotEmpty()) r.answered else r.candidates
            // distinctBy guards the LazyColumn: a duplicate key crashes it.
            val sorted = source.distinctBy { it.endpoint }.sortedByDescending { it.score }
            return when (filter) {
                ResultFilter.USABLE -> sorted.filter { it.healthy }
                ResultFilter.FLAGGED -> sorted.filter { !it.healthy }
            }
        }

    val progressFraction: Float
        get() = when {
            total > 0 -> (tested.toFloat() / total).coerceIn(0f, 1f)
            else -> 0f
        }
}

class ScanViewModel(app: Application) : AndroidViewModel(app) {

    // The scan itself lives in the process-wide session so it survives the
    // activity, and a foreground service keeps the process alive.
    private val session = ScanSession.get(app)

    val state: StateFlow<UiState> = session.state

    fun updateSettings(transform: (ScanSettings) -> ScanSettings) = session.updateSettings(transform)

    /** Replaces the custom ranges text (from a pasted file) and switches the
     * import mode to line-by-line so each line is treated as one CIDR or IP. */
    fun setCustomRanges(text: String) {
        updateSettings { it.copy(customRanges = text, importMode = "lines") }
    }

    fun startScan() = session.startScan()

    fun stopScan() = session.stopScan()

    fun setFilter(f: ResultFilter) = session.update { it.copy(filter = f) }

    fun consumeMessage() = session.update { it.copy(message = null) }
    fun updateMessage(text: String) = session.update { it.copy(message = text) }

    fun consumeConfigApplied() = session.update { it.copy(configApplied = null) }

    /** Opens the detail sheet for a candidate (the result row's tap target). */
    fun showDetails(c: Candidate) = session.update { it.copy(selected = c) }

    /** Closes the detail sheet. */
    fun dismissDetails() = session.update { it.copy(selected = null) }

    /**
     * The endpoints as text for copying, sharing or saving. "working" keeps
     * only addresses that passed every check; "phase1" keeps every address
     * that answered. Copy and Share default to working.
     */
    fun exportText(mode: String = "working"): String = session.exportText(mode)

    /** Phase 2 output: only the working addresses, saved as working_ips.txt. */
    fun exportWorkingText(): String = exportText("working")

    fun usableCount(): Int = exportWorkingText().lineSequence().count { it.isNotBlank() }

    // No onCleared stop: closing the screen must not kill the scan.
}
