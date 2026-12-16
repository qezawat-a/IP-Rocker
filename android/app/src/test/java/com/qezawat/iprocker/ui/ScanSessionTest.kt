package com.qezawat.iprocker.ui

import com.qezawat.iprocker.data.BlockInfo
import com.qezawat.iprocker.data.Candidate
import com.qezawat.iprocker.data.ResultStore
import com.qezawat.iprocker.data.ScanReport
import com.qezawat.iprocker.data.ScanSettings
import com.qezawat.iprocker.data.ScannerBridge
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ScanSessionTest {

    @Test
    fun `stop sets stopping before bridge stop and saves partial report unfinished`() = runTest {
        val bridge = FakeBridge()
        val saved = mutableListOf<ResultStore.Saved>()
        withSession(bridge, saved) { session ->
            advanceUntilIdle()
            bridge.onStop = { assertEquals("stopping", session.state.value.phase) }

            session.startScan()
            advanceUntilIdle()
            assertEquals(1, bridge.started.size)

            val report = ScanReport(
                tested = 12,
                hits = 2,
                candidates = listOf(candidate("1.1.1.1"), candidate("2.2.2.2", healthy = false)),
                answered = listOf(candidate("1.1.1.1"), candidate("2.2.2.2", healthy = false)),
            )
            session.stopScan()
            bridge.events.tryEmit(ScannerBridge.Event.Finished(report))
            advanceUntilIdle()

            val state = session.state.value
            assertEquals(1, bridge.stopCalls)
            assertFalse(state.scanning)
            assertEquals("stopped", state.phase)
            assertEquals(report, state.report)
            assertEquals("Stopped after 12 probed, 2 answered.", state.message)
            assertEquals(state.message, state.lastOutcome)
            assertEquals(1, saved.size)
            assertFalse(saved.single().finished)
            assertEquals(report, saved.single().report)
        }
    }

    @Test
    fun `stopped scan through failed event stays stopped and saves unfinished`() = runTest {
        val bridge = FakeBridge()
        val saved = mutableListOf<ResultStore.Saved>()
        withSession(bridge, saved) { session ->
            advanceUntilIdle()

            session.startScan()
            advanceUntilIdle()
            session.stopScan()
            bridge.events.tryEmit(ScannerBridge.Event.Failed("scan cancelled"))
            advanceUntilIdle()

            val state = session.state.value
            assertFalse(state.scanning)
            assertEquals("stopped", state.phase)
            assertTrue(state.lastOutcome!!.startsWith("Stopped after 0 probed."))
            assertEquals(state.lastOutcome, state.message)
            assertEquals(1, saved.size)
            assertFalse(saved.single().finished)
        }
    }

    @Test
    fun `completed scan is saved as finished`() = runTest {
        val bridge = FakeBridge()
        val saved = mutableListOf<ResultStore.Saved>()
        withSession(bridge, saved) { session ->
            advanceUntilIdle()

            session.startScan()
            advanceUntilIdle()
            val report = ScanReport(
                tested = 100,
                hits = 1,
                candidates = listOf(candidate("1.1.1.1")),
                answered = listOf(candidate("1.1.1.1")),
            )
            bridge.events.tryEmit(ScannerBridge.Event.Finished(report))
            advanceUntilIdle()

            assertEquals("done", session.state.value.phase)
            assertEquals(1, saved.size)
            assertTrue(saved.single().finished)
            assertEquals(report, saved.single().report)
        }
    }

    @Test
    fun `pending debounced save cannot overwrite finished snapshot`() = runTest {
        val bridge = FakeBridge()
        val saved = mutableListOf<ResultStore.Saved>()
        withSession(bridge, saved) { session ->
            advanceUntilIdle()

            session.startScan()
            advanceUntilIdle()
            val hit = candidate("1.1.1.1")
            bridge.events.tryEmit(ScannerBridge.Event.Hit(hit))
            runCurrent()
            advanceTimeBy(1_000)
            assertTrue(saved.isEmpty())

            val report = ScanReport(tested = 10, hits = 1, candidates = listOf(hit), answered = listOf(hit))
            bridge.events.tryEmit(ScannerBridge.Event.Finished(report))
            runCurrent()
            advanceUntilIdle()

            assertEquals(1, saved.size)
            assertTrue(saved.single().finished)
            assertEquals(report, saved.single().report)
            assertEquals(listOf(hit), saved.single().liveHits)
        }
    }

    @Test
    fun `start total includes every selected port`() = runTest {
        val bridge = FakeBridge()
        val saved = mutableListOf<ResultStore.Saved>()
        val settings = ScanSettings(count = 5, port = 443, ports = "443,2053,8443")
        withSession(bridge, saved, settings) { session ->
            advanceUntilIdle()

            session.startScan()
            assertEquals(15, session.state.value.total)
            advanceUntilIdle()
            assertEquals(15, session.state.value.total)
        }
    }

    @Test
    fun `start failure clears scanning and records outcome`() = runTest {
        val bridge = FakeBridge().apply { buildError = IllegalStateException("bad request") }
        val saved = mutableListOf<ResultStore.Saved>()
        withSession(bridge, saved) { session ->
            advanceUntilIdle()

            session.startScan()
            advanceUntilIdle()

            val state = session.state.value
            assertFalse(state.scanning)
            assertEquals("failed", state.phase)
            assertEquals("bad request", state.message)
            assertEquals("bad request", state.lastOutcome)
            assertTrue(bridge.started.isEmpty())
        }
    }

    private suspend fun TestScope.withSession(
        bridge: FakeBridge,
        saved: MutableList<ResultStore.Saved>,
        settings: ScanSettings = ScanSettings(),
        loadSaved: () -> ResultStore.Saved? = { null },
        block: suspend (ScanSession) -> Unit,
    ) {
        val ioDispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
        try {
            val session = ScanSession.forTest(
                scope = scope,
                ioDispatcher = ioDispatcher,
                bridge = bridge,
                settingsFlow = MutableStateFlow(settings),
                loadSaved = loadSaved,
                saveToStore = { saved += it },
            )
            block(session)
        } finally {
            scope.cancel()
        }
    }

    private fun candidate(ip: String, healthy: Boolean = true) = Candidate(
        ip = ip,
        port = 443,
        score = if (healthy) 80.0 else 0.0,
        healthy = healthy,
    )

    private class FakeBridge : ScanSessionBridge {
        override val progress: MutableStateFlow<ScannerBridge.Progress> =
            MutableStateFlow(ScannerBridge.Progress())
        override val events: MutableSharedFlow<ScannerBridge.Event> =
            MutableSharedFlow(extraBufferCapacity = 32)

        var buildError: Throwable? = null
        var onStop: (() -> Unit)? = null
        var stopCalls = 0
        val started = mutableListOf<Any>()

        override fun buildRequest(settings: ScanSettings): Pair<Any, String?> {
            buildError?.let { throw it }
            return Any() to null
        }

        override fun start(request: Any) {
            started += request
        }

        override fun stop() {
            stopCalls++
            onStop?.invoke()
        }

        override fun blockProfile(): List<BlockInfo> = emptyList()
    }
}
