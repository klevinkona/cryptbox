package com.cryptbox.app;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.provider.MediaStore;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class SyncJobService extends JobService {
    public static final int JOB_ID = 4201;
    public static final int PHOTO_TRIGGER_JOB_ID = 4202;
    public static final String PREFS = "cryptbox_schedule";
    public static final String KEY_INTERVAL_MIN = "interval_min";
    public static final String KEY_WIFI_ONLY = "wifi_only";

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    public static void schedule(Context ctx, int intervalMinutes, boolean wifiOnly) {
        SharedPreferences sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        sp.edit()
            .putInt(KEY_INTERVAL_MIN, intervalMinutes)
            .putBoolean(KEY_WIFI_ONLY, wifiOnly)
            .apply();

        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js == null) return;
        js.cancel(JOB_ID);
        if (intervalMinutes > 0) {
            long periodMs = Math.max(15, intervalMinutes) * 60_000L;
            ComponentName component = new ComponentName(ctx, SyncJobService.class);
            JobInfo job = new JobInfo.Builder(JOB_ID, component)
                .setPeriodic(periodMs)
                .setRequiredNetworkType(wifiOnly ? JobInfo.NETWORK_TYPE_UNMETERED : JobInfo.NETWORK_TYPE_ANY)
                .setRequiresCharging(CameraUploadHelper.isChargingOnly(ctx))
                .setPersisted(true)
                .build();
            js.schedule(job);
        }
        schedulePhotoTrigger(ctx);
    }

    /**
     * Schedules an instant MediaStore content-URI trigger so newly captured photos back up
     * automatically within seconds when Camera Upload is enabled (#32).
     */
    public static void schedulePhotoTrigger(Context ctx) {
        if (Build.VERSION.SDK_INT < 24) return;
        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js == null) return;
        js.cancel(PHOTO_TRIGGER_JOB_ID);
        if (!CameraUploadHelper.isEnabled(ctx)) return;

        boolean wifiOnly = isWifiOnly(ctx);
        boolean chargingOnly = CameraUploadHelper.isChargingOnly(ctx);
        ComponentName component = new ComponentName(ctx, SyncJobService.class);
        JobInfo.Builder b = new JobInfo.Builder(PHOTO_TRIGGER_JOB_ID, component)
            .addTriggerContentUri(new JobInfo.TriggerContentUri(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                JobInfo.TriggerContentUri.FLAG_NOTIFY_FOR_DESCENDANTS
            ))
            .setTriggerContentUpdateDelay(5_000L)
            .setTriggerContentMaxDelay(30_000L)
            .setRequiredNetworkType(wifiOnly ? JobInfo.NETWORK_TYPE_UNMETERED : JobInfo.NETWORK_TYPE_ANY)
            .setRequiresCharging(chargingOnly);
        js.schedule(b.build());
    }

    public static int getIntervalMinutes(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_INTERVAL_MIN, 0);
    }

    public static boolean isWifiOnly(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_WIFI_ONLY, true);
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        executor.execute(() -> {
            try {
                File base = new File(getFilesDir(), "cryptbox");
                File vaultDir = new File(base, "CryptBox");
                vaultDir.mkdirs();
                String rcloneBin = new File(getApplicationInfo().nativeLibraryDir, "librclone.so").getAbsolutePath();
                String ksPass = KeystoreHelper.getOrCreateConfigPassword(this);
                CryptBoxBridge.nativeInitEnvEx(base.getAbsolutePath(), rcloneBin, ksPass);
                if (CameraUploadHelper.isEnabled(this)) {
                    CameraUploadHelper.backupNewMedia(this, vaultDir);
                }
                CryptBoxBridge.nativeSync(false);
            } finally {
                if (params.getJobId() == PHOTO_TRIGGER_JOB_ID) {
                    schedulePhotoTrigger(this);
                }
                jobFinished(params, false);
            }
        });
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }

    @Override
    public void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }
}
