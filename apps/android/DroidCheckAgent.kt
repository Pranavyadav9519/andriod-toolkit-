package com.droidcheck.monitor.agent

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Authorized DroidCheck Monitor Android Agent (WorkManager).
 *
 * Platform & Permission Notes:
 * - Collects only standard OS health telemetry (battery, free storage, OS & security patch level).
 * - Requires explicit user consent stored in encrypted/private app preferences before syncing.
 * - Does NOT bypass Android sandbox restrictions or access private app data.
 */
class DroidCheckHealthWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val serverUrl = inputData.getString("server_url") ?: return@withContext Result.failure()
        val deviceId = inputData.getString("device_id") ?: return@withContext Result.failure()
        val deviceToken = inputData.getString("device_token") ?: return@withContext Result.failure()
        val consentGranted = inputData.getBoolean("consent_granted", false)
        if (!consentGranted) {
            return@withContext Result.failure()
        }

        val payload = JSONObject().apply {
            put("device_id", deviceId)
            put("battery_percent", readBatteryPercent(applicationContext))
            put("storage_free_mb", readFreeStorageMb())
            put("os_version", "Android ${Build.VERSION.RELEASE}")
            put("security_patch_level", if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH else "")
            put("connectivity", "online")
        }

        val url = URL("${serverUrl.trimEnd('/')}/api/v1/monitoring/checkin")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("X-Device-Token", deviceToken)
            doOutput = true
            connectTimeout = 10_000
            readTimeout = 10_000
        }

        conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        if (conn.responseCode in 200..299) Result.success() else Result.retry()
    }

    private fun readBatteryPercent(context: Context): Int? {
        val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) ?: return null
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        return if (level >= 0 && scale > 0) (level * 100) / scale else null
    }

    private fun readFreeStorageMb(): Long {
        val stat = StatFs(Environment.getDataDirectory().path)
        return (stat.availableBytes / (1024L * 1024L))
    }
}
