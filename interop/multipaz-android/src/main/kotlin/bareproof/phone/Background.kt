package bareproof.phone

import android.app.ActivityManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.await
import java.io.File
import java.time.Instant
import java.util.concurrent.TimeUnit
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** Records when Android lets the app run, which is when a wallet could refill. It contacts nobody. */
object Background {
    private fun file(context: Context) = File(context.filesDir, "background.jsonl")

    suspend fun start(context: Context) {
        val online = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        val manager = WorkManager.getInstance(context)
        for ((name, hours) in listOf("hourly" to 1L, "daily" to 24L)) {
            val work = PeriodicWorkRequestBuilder<Recorder>(hours, TimeUnit.HOURS).setConstraints(online).addTag("name:$name").build()
            manager.enqueueUniquePeriodicWork(name, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, work).await()
        }
        record(context, "started")
    }

    suspend fun stop(context: Context) {
        WorkManager.getInstance(context).cancelAllWork().await()
        record(context, "stopped")
    }

    @Synchronized
    fun record(context: Context, event: String) {
        val network = context.getSystemService(ConnectivityManager::class.java).let { it.getNetworkCapabilities(it.activeNetwork) }
        val power = context.getSystemService(PowerManager::class.java)
        file(context).appendText(buildJsonObject {
            put("at", Instant.now().toString())
            put("event", event)
            // 10 active, 20 working set, 30 frequent, 40 rare, 45 restricted.
            if (Build.VERSION.SDK_INT >= 28) put("bucket", context.getSystemService(UsageStatsManager::class.java).appStandbyBucket)
            // False only if the app was not on the screen, which is the case that matters.
            put("onScreen", ActivityManager.RunningAppProcessInfo().also(ActivityManager::getMyMemoryState).importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE)
            put("online", network?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true)
            put("charging", context.getSystemService(BatteryManager::class.java).isCharging)
            put("idle", power.isDeviceIdleMode)
            put("saver", power.isPowerSaveMode)
        }.toString() + "\n")
    }

    fun lines(context: Context): List<String> = file(context).takeIf { it.isFile }?.readLines() ?: emptyList()
}

class Recorder(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        Background.record(applicationContext, tags.first { it.startsWith("name:") }.removePrefix("name:"))
        return Result.success()
    }
}
