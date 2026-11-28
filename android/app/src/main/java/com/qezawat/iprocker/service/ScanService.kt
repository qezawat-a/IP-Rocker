package com.qezawat.iprocker.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.qezawat.iprocker.MainActivity
import com.qezawat.iprocker.R
import com.qezawat.iprocker.ui.ScanSession
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Foreground service that keeps the process alive while a scan runs.
 *
 * Without it Android treats the app as cached a few minutes after the user
 * leaves, freezes or kills it, and the scan (with everything it found) dies.
 * It also holds a partial wake lock and a Wi-Fi lock so the sockets keep
 * moving with the screen off. It stops itself as soon as the scan ends.
 */
class ScanService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var observing = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            ScanSession.get(this).stopScan()
            return START_NOT_STICKY
        }
        ensureChannel()
        val started = runCatching {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification("starting", 0, 0, 0),
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0,
            )
        }
        if (started.isFailure) {
            // Never crash the app over the service: the scan still runs while
            // the app is open, it just is not protected in the background.
            Log.w(TAG, "could not enter the foreground", started.exceptionOrNull())
            stopSelf()
            return START_NOT_STICKY
        }
        acquireLocks()
        if (!observing) {
            observing = true
            scope.launch {
                ScanSession.get(this@ScanService).state.collectLatest { s ->
                    if (!s.scanning) {
                        stopSelfCleanly()
                        return@collectLatest
                    }
                    val nm = getSystemService(NotificationManager::class.java)
                    runCatching {
                        nm?.notify(NOTIFICATION_ID, buildNotification(s.phase, s.tested, s.total, s.hits))
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun stopSelfCleanly() {
        releaseLocks()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        releaseLocks()
        scope.cancel()
        super.onDestroy()
    }

    private fun acquireLocks() {
        if (wakeLock == null) {
            wakeLock = (getSystemService(Context.POWER_SERVICE) as PowerManager)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "iprocker:scan")
                .apply {
                    setReferenceCounted(false)
                    // Upper bound so a stuck scan can never drain the battery.
                    acquire(3 * 60 * 60 * 1000L)
                }
        }
        if (wifiLock == null) {
            runCatching {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                @Suppress("DEPRECATION")
                wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "iprocker:scan").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
        }
    }

    private fun releaseLocks() {
        runCatching { wakeLock?.takeIf { it.isHeld }?.release() }
        runCatching { wifiLock?.takeIf { it.isHeld }?.release() }
        wakeLock = null
        wifiLock = null
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Scan progress", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Shown while a scan runs in the background"
                    setShowBadge(false)
                },
            )
        }
    }

    private fun buildNotification(phase: String, tested: Int, total: Int, hits: Int): Notification {
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, ScanService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val b = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("IP ROCKER · $phase")
            .setContentText("$tested of $total · $hits answered")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setContentIntent(open)
            .addAction(0, "Stop", stop)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        if (total > 0) b.setProgress(total, tested.coerceAtMost(total), false) else b.setProgress(0, 0, true)
        return b.build()
    }

    companion object {
        private const val TAG = "ScanService"
        private const val CHANNEL_ID = "scan"
        private const val NOTIFICATION_ID = 42
        private const val ACTION_STOP = "com.qezawat.iprocker.STOP_SCAN"

        fun start(context: Context) {
            runCatching {
                ContextCompat.startForegroundService(context, Intent(context, ScanService::class.java))
            }.onFailure { Log.w(TAG, "could not start scan service", it) }
        }
    }
}
