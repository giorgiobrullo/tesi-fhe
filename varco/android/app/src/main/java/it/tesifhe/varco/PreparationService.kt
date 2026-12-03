package it.tesifhe.varco

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import it.tesifhe.varco.ui.Preparation
import it.tesifhe.varco.ui.SetupStage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Keeps a device preparation that the person started going while Varco is not on screen, with a
 * progress notification and «Interrompi» (Android's counterpart of the iOS continued processing
 * task). The work itself runs in [it.tesifhe.varco.ui.VarcoModel]; this service only makes the
 * process a foreground one and shows the progress. Type `dataSync`: it generates the key files on
 * the device and uploads the evaluation key (about 300 MB).
 */
class PreparationService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var ticker: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private val model get() = (application as VarcoApplication).model

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            model.stopPreparation()
            // The step under way (key generation) ends first: the service, and the processor with it,
            // stays until it has, or the process could be frozen halfway in the background.
            if (ticker == null) finish()
            return START_NOT_STICKY
        }
        // Started with startForegroundService: Android requires startForeground before anything
        // else, even when the preparation has already ended (it then goes away straight after).
        ensureChannel(this)
        val preparation = model.state.value.preparation
        val started = runCatching {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification(preparation),
                if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0)
        }
        // Not allowed now (for example, Varco already left the foreground): the work goes on in the app.
        if (started.isFailure || preparation == null || preparation.stopping) {
            finish()
            return START_NOT_STICKY
        }
        model.preparationRunsAsService(true)
        // A foreground service keeps the process, not the processor: with the screen off, key
        // generation and the upload would otherwise slow to a crawl.
        if (wakeLock == null) wakeLock = getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "varco:preparation").apply { acquire(WAKE_LOCK_TIMEOUT) }
        if (ticker == null) ticker = scope.launch {
            // Once a second: notifications updated more often are dropped by the system.
            while (isActive) {
                val current = model.state.value.preparation ?: break
                getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(current))
                delay(1_000)
            }
            finish()
        }
        return START_NOT_STICKY
    }

    /** Android 15+: the daily `dataSync` time is used up; the work stops like a manual stop. */
    override fun onTimeout(startId: Int, fgsType: Int) {
        model.stopPreparation("Android ha interrotto la preparazione dopo troppo tempo in secondo piano. Tocca «Completa preparazione» per riprenderla.")
        finish()
    }

    override fun onDestroy() {
        model.preparationRunsAsService(false)
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        scope.cancel()
        super.onDestroy()
    }

    private fun finish() {
        // Cancelled, so no tick re-posts the notification once the service has left the foreground.
        ticker?.cancel()
        ticker = null
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        model.preparationRunsAsService(false)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /**
     * The same steps as the bar in the app. Key generation reports no progress of its own, so
     * within that step the bar advances at an even pace over the time it took last time on this
     * device, held below the end until it finishes.
     */
    private fun notification(preparation: Preparation?): android.app.Notification {
        val now = SystemClock.elapsedRealtime()
        val fraction = preparation?.fraction(now, model.expectedKeyGenerationMillis, model.upload.value) ?: 0f
        val stopping = preparation == null || preparation.stopping
        // The launcher's own intent (no package): Android then brings the open task forward instead of
        // starting a second Varco on top of it.
        // Started otherwise (from the store, with the package in its intent) the task does not match:
        // single top then reuses the Varco on top rather than adding another.
        val open = PendingIntent.getActivity(this, 0,
            Intent(this, MainActivity::class.java).setAction(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, PreparationService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(when {
                preparation == null -> "Preparazione del dispositivo"
                preparation.stopping -> "Interruzione della preparazione…"
                else -> preparation.stage.title
            })
            .setContentText(if (preparation?.stopping == true) "Si ferma alla fine del passo in corso." else preparation?.caption(now, model.upload.value))
            .setSubText("Preparazione del dispositivo")
            .setProgress(1000, (fraction * 1000).toInt(), stopping)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_PROGRESS)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(open)
            .apply { if (!stopping) addAction(0, "Interrompi", stop) }
            .build()
    }

    companion object {
        const val CHANNEL = "preparation"
        private const val NOTIFICATION_ID = 1
        private const val ACTION_STOP = "it.tesifhe.varco.STOP_PREPARATION"
        /** Well beyond a preparation on a slow link (keys plus 300 MB), within the dataSync limit; released at the end. */
        private const val WAKE_LOCK_TIMEOUT = 3 * 60 * 60 * 1000L

        fun start(context: Context) {
            runCatching { ContextCompat.startForegroundService(context, Intent(context, PreparationService::class.java)) }
        }

        private fun ensureChannel(context: Context) {
            if (Build.VERSION.SDK_INT < 26) return
            val manager = context.getSystemService(NotificationManager::class.java)
            if (manager.getNotificationChannel(CHANNEL) != null) return
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "Preparazione del dispositivo",
                NotificationManager.IMPORTANCE_LOW).apply {
                description = "Avanzamento di chiavi e collegamento al server, con la possibilità di interromperli."
                setShowBadge(false)
            })
        }
    }
}
