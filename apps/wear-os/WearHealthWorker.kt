package com.droidcheck.monitor.wear

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Authorized DroidCheck Monitor Wear OS Agent.
 * Collects supported watch battery and OS version telemetry with explicit user consent.
 */
class WearHealthWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val serverUrl = inputData.getString("server_url") ?: return@withContext Result.failure()
        val deviceId = inputData.getString("device_id") ?: return@withContext Result.failure()
        if (!inputData.getBoolean("consent_granted", false)) return@withContext Result.failure()

        val intent = applicationContext.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = intent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = intent?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val battery = if (level >= 0 && scale > 0) (level * 100) / scale else null

        val payload = JSONObject().apply {
            put("device_id", deviceId)
            if (battery != null) put("battery_percent", battery)
            put("os_version", "WearOS ${Build.VERSION.RELEASE}")
            put("connectivity", "online")
        }

        val conn = (URL("${serverUrl.trimEnd('/')}/api/v1/monitoring/checkin").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            setRequestProperty("Content-Type", "application/json")
            doOutput = true
        }
        conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
        if (conn.responseCode in 200..299) Result.success() else Result.retry()
    }
}
