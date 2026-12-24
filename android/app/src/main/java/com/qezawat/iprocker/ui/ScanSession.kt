package com.qezawat.iprocker.ui

import android.content.Context
import com.qezawat.iprocker.data.BlockInfo
import com.qezawat.iprocker.data.Candidate
import com.qezawat.iprocker.data.DnsSeed
import com.qezawat.iprocker.data.NetworkGuard
import com.qezawat.iprocker.data.ResultStore
import com.qezawat.iprocker.data.ScanSettings
import com.qezawat.iprocker.data.ScannerBridge
import com.qezawat.iprocker.data.SettingsRepository
import com.qezawat.iprocker.service.ScanService
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobile.ScanRequest as GoScanRequest

/** The scanner operations the session needs, with the native request kept behind the bridge. */
internal interface ScanSessionBridge {
    val progress: StateFlow<ScannerBridge.Progress>
    val events: SharedFlow<ScannerBridge.Event>

    fun buildRequest(settings: ScanSettings): Pair<Any, String?>
    fun start(request: Any)
    fun stop()
    fun blockProfile(): List<BlockInfo>
}

private class AndroidScanSessionBridge(
    private val bridge: ScannerBridge = ScannerBridge(),
) : ScanSessionBridge {
    override val progress: StateFlow<ScannerBridge.Progress> get() = bridge.progress
    override val events: SharedFlow<ScannerBridge.Event> get() = bridge.events

    override fun buildRequest(settings: ScanSettings): Pair<Any, String?> {
        val (request, applied) = bridge.buildRequest(settings)
        return request to applied
    }

    override fun start(request: Any) {
        bridge.start(request as GoScanRequest)
    }

    override fun stop() = bridge.stop()

    override fun blockProfile(): List<BlockInfo> = bridge.blockProfile()
}

/**
 * The scan lives here, for the whole process, not in the ViewModel.
 *
 * The ViewModel used to own the scanner and stopped it in onCleared, so
 * backing out of the app killed the scan, and with no foreground service
 * Android froze or killed the process within minutes and the results were
 * gone. Now the scan belongs to this process-wide session, a foreground
 * service keeps the process alive while it runs, and every hit is saved to
 * disk so even a kill loses nothing.
 */
class ScanSession private constructor(
    private val scope: CoroutineScope,
    private val ioDispatcher: CoroutineDispatcher,
    private val bridge: ScanSessionBridge,
    settingsFlow: Flow<ScanSettings>,
    private val saveSettings: suspend (ScanSettings) -> Unit,
    loadSaved: () -> ResultStore.Saved?,
    private val saveToStore: (ResultStore.Saved) -> Unit,
    private val isVpnActive: () -> Boolean,
    private val startScanService: () -> Unit,
    private val prepareSettings: (ScanSettings) -> DnsSeed.Prepared,
) {

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var saveJob: Job? = null
    private val saveLock = Any()
    private val seen = HashSet<String>()

    init {
        // Restore the last scan, finished or interrupted.
        loadSaved()?.let { saved ->
            saved.liveHits.forEach { seen.add(it.endpoint) }
            _state.update {
                it.copy(
                    liveHits = saved.liveHits,
                    report = saved.report,
                    phase = if (saved.finished) "done" else "interrupted",
                    hits = saved.report?.hits?.toInt() ?: saved.liveHits.size,
                    tested = saved.report?.tested?.toInt() ?: 0,
                    message = if (!saved.finished && saved.liveHits.isNotEmpty())
                        "The last scan was cut short. Its ${saved.liveHits.size} answered addresses were kept."
                    else null,
                )
            }
        }
        scope.launch {
            settingsFlow.collect { saved ->
                _state.update { it.copy(settings = saved) }
            }
        }
        scope.launch {
            bridge.progress.collect { p ->
                if (!_state.value.scanning) return@collect
                _state.update {
                    it.copy(
                        phase = p.phase,
                        tested = p.tested,
                        total = p.total,
                        hits = p.hits,
                        inFlight = p.inFlight,
                    )
                }
            }
        }
        scope.launch {
            bridge.events.collect { event ->
                when (event) {
                    is ScannerBridge.Event.Hit -> {
                        // The same endpoint can arrive twice; a duplicate key
                        // in the result list crashes Compose's LazyColumn.
                        val added = synchronized(seen) { seen.add(event.candidate.endpoint) }
                        if (added) {
                            _state.update { it.copy(liveHits = it.liveHits + event.candidate) }
                            scheduleSave()
                        }
                    }

                    is ScannerBridge.Event.Finished -> {
                        val report = event.report
                        // The Go scanner returns the partial report on cancel, so a
                        // Stop arrives here as Finished rather than Failed.
                        val stopped = _state.value.phase == "stopping"
                        val note = when {
                            stopped && report.hits == 0L ->
                                "Stopped after ${report.tested} probed. No address answered: your network may be " +
                                    "blocking this range, or the port and SNI do not match your config."
                            stopped -> "Stopped after ${report.tested} probed, ${report.hits} answered."
                            report.cleanCount == 0 && report.hits > 0 ->
                                "${report.hits} addresses answered but none passed every check. " +
                                    "Try turning off Strict, lowering the minimum speed, or scanning more addresses."
                            report.hits == 0L ->
                                "No address answered. Your network may be blocking the whole range, " +
                                    "or the port and SNI do not match your config."
                            else -> "${report.cleanCount} usable addresses found."
                        } + if (report.reputationError.isNotBlank()) {
                            " Reputation provider unavailable — results are not verified clean."
                        } else {
                            ""
                        }
                        _state.update {
                            it.copy(
                                scanning = false,
                                report = report,
                                phase = if (stopped) "stopped" else "done",
                                inFlight = 0,
                                message = note,
                                lastOutcome = note,
                            )
                        }
                        saveNow(finished = !stopped)
                    }

                    is ScannerBridge.Event.Failed -> {
                        _state.update {
                            // A Stop ends the scan through the same error path;
                            // say it was stopped and keep what it reached.
                            val stopped = it.phase == "stopping"
                            val outcome = when {
                                stopped && it.hits == 0 ->
                                    "Stopped after ${it.tested} probed. No address answered: your network may be " +
                                        "blocking this range, or the port and SNI do not match your config."
                                stopped -> "Stopped after ${it.tested} probed, ${it.hits} answered."
                                it.hits == 0 -> "${event.message} No address answered."
                                else -> event.message
                            }
                            it.copy(
                                scanning = false,
                                phase = if (stopped) "stopped" else "failed",
                                inFlight = 0,
                                message = outcome,
                                lastOutcome = outcome,
                            )
                        }
                        saveNow(finished = false)
                    }

                    is ScannerBridge.Event.Log -> _state.update { it.copy(message = event.message) }
                }
            }
        }
        scope.launch {
            val profile = runCatching { bridge.blockProfile() }.getOrElse { emptyList() }
            _state.update { it.copy(blockProfile = profile) }
        }
    }

    private fun scheduleSave() {
        if (saveJob?.isActive == true) return
        saveJob = scope.launch(ioDispatcher) {
            delay(2_000)
            saveNow(finished = false)
        }
    }

    private fun saveNow(finished: Boolean) {
        // Cancel a pending debounced save so it cannot overwrite this snapshot
        // with finished=false after the scan has already ended.
        saveJob?.cancel()
        saveJob = null
        val s = _state.value
        scope.launch(ioDispatcher) {
            synchronized(saveLock) {
                saveToStore(
                    ResultStore.Saved(
                        liveHits = s.liveHits,
                        report = s.report,
                        finished = finished,
                        savedAtMs = System.currentTimeMillis(),
                    ),
                )
            }
        }
    }

    fun updateSettings(transform: (ScanSettings) -> ScanSettings) {
        val next = transform(_state.value.settings)
        _state.update { it.copy(settings = next) }
        scope.launch { saveSettings(next) }
    }

    fun startScan() {
        if (_state.value.scanning) return
        if (isVpnActive()) {
            _state.update {
                it.copy(message = "VPN is on. Turn it off and scan again: a scan through a VPN measures the VPN's route, not yours.")
            }
            return
        }
        synchronized(seen) { seen.clear() }
        _state.update {
            it.copy(
                scanning = true,
                phase = "starting",
                tested = 0,
                hits = 0,
                inFlight = 0,
                total = it.settings.count * it.settings.selectedPorts().size,
                liveHits = emptyList(),
                report = null,
                message = null,
                lastOutcome = null,
                configApplied = null,
            )
        }
        // Keep the process alive while the scan runs, even with the app closed.
        startScanService()

        scope.launch {
            val result = runCatching {
                withContext(ioDispatcher) {
                    val prepared = prepareSettings(_state.value.settings)
                    val (request, applied) = bridge.buildRequest(prepared.settings)
                    bridge.start(request)
                    prepared.note?.let { note ->
                        _state.update { it.copy(message = note, total = prepared.settings.count) }
                    }
                    applied
                }
            }
            result.onSuccess { applied ->
                if (applied != null) {
                    _state.update { it.copy(configApplied = "Using your config: $applied") }
                }
            }.onFailure { e ->
                val outcome = e.message ?: "Could not start the scan"
                _state.update {
                    it.copy(scanning = false, phase = "failed", message = outcome, lastOutcome = outcome)
                }
            }
        }
    }

    fun stopScan() {
        // Mark stopping first: the Go scanner can deliver its partial report
        // immediately after cancel, and Finished uses this phase to tell a
        // stopped scan from a completed one.
        _state.update { it.copy(phase = "stopping") }
        bridge.stop()
    }

    fun update(transform: (UiState) -> UiState) = _state.update(transform)

    /**
     * The endpoints as text. "working" (the default) keeps only addresses that
     * passed every check; "phase1" keeps every address that answered.
     */
    fun exportText(mode: String): String {
        val s = _state.value
        val report = s.report
        val source: List<Candidate> = when {
            report != null ->
                if (mode == "phase1") report.answered.ifEmpty { report.candidates } else report.clean
            else ->
                s.liveHits.filter { mode == "phase1" || it.healthy }.sortedByDescending { it.score }
        }
        return source.distinctBy { it.endpoint }.joinToString("\n") { it.endpoint }
    }

    companion object {
        @Volatile
        private var instance: ScanSession? = null

        fun get(context: Context): ScanSession =
            instance ?: synchronized(this) {
                instance ?: create(context.applicationContext).also { instance = it }
            }

        private fun create(app: Context): ScanSession {
            val settingsRepo = SettingsRepository(app)
            val store = ResultStore(app)
            return ScanSession(
                scope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
                ioDispatcher = Dispatchers.IO,
                bridge = AndroidScanSessionBridge(),
                settingsFlow = settingsRepo.settings,
                saveSettings = { settingsRepo.save(it) },
                loadSaved = { store.load() },
                saveToStore = { store.save(it) },
                isVpnActive = { NetworkGuard.vpnActive(app) },
                startScanService = { ScanService.start(app) },
                prepareSettings = { DnsSeed.prepare(it) },
            )
        }

        internal fun forTest(
            scope: CoroutineScope,
            ioDispatcher: CoroutineDispatcher,
            bridge: ScanSessionBridge,
            settingsFlow: Flow<ScanSettings> = flowOf(ScanSettings()),
            saveSettings: suspend (ScanSettings) -> Unit = {},
            loadSaved: () -> ResultStore.Saved? = { null },
            saveToStore: (ResultStore.Saved) -> Unit = {},
            isVpnActive: () -> Boolean = { false },
            startScanService: () -> Unit = {},
            prepareSettings: (ScanSettings) -> DnsSeed.Prepared = { DnsSeed.Prepared(it, null) },
        ): ScanSession = ScanSession(
            scope = scope,
            ioDispatcher = ioDispatcher,
            bridge = bridge,
            settingsFlow = settingsFlow,
            saveSettings = saveSettings,
            loadSaved = loadSaved,
            saveToStore = saveToStore,
            isVpnActive = isVpnActive,
            startScanService = startScanService,
            prepareSettings = prepareSettings,
        )
    }
}
