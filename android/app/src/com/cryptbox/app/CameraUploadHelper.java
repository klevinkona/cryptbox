package com.cryptbox.app;

import android.Manifest;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.provider.MediaStore;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CryptBox Photos & Auto-Upload Pro helper (#26, #32).
 * Scans MediaStore (Camera, optional Screenshots & WhatsApp) and copies new media into
 * `<vault>/Photos/<Source>/YYYY/MM/` for zero-knowledge encrypted sync, and computes
 * 100% local "On This Day" Memories with zero cloud AI.
 */
public final class CameraUploadHelper {
    private static final String PREFS = "cryptbox_camera_upload";
    private static final String KEY_ENABLED = "enabled";
    private static final String KEY_INCLUDE_VIDEOS = "include_videos";
    private static final String KEY_INCLUDE_SCREENSHOTS = "include_screenshots";
    private static final String KEY_INCLUDE_WHATSAPP = "include_whatsapp";
    private static final String KEY_CHARGING_ONLY = "charging_only";
    private static final String KEY_UPLOADED_IDS = "uploaded_ids";
    private static final String KEY_TOTAL_COPIED = "total_copied";

    private static final Pattern YMD_PATTERN = Pattern.compile("(19\\d{2}|20\\d{2})[-_]?([01]\\d)[-_]?([0-3]\\d)");

    public static final class MemoryItem {
        public final File file;
        public final int yearsAgo;
        public final int year;

        public MemoryItem(File file, int yearsAgo, int year) {
            this.file = file;
            this.yearsAgo = yearsAgo;
            this.year = year;
        }
    }

    private CameraUploadHelper() {}

    public static boolean isEnabled(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_ENABLED, false);
    }

    public static void setEnabled(Context ctx, boolean enabled) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ENABLED, enabled)
            .apply();
    }

    public static boolean isIncludeVideos(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_INCLUDE_VIDEOS, false);
    }

    public static void setIncludeVideos(Context ctx, boolean includeVideos) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_INCLUDE_VIDEOS, includeVideos)
            .apply();
    }

    public static boolean isIncludeScreenshots(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_INCLUDE_SCREENSHOTS, false);
    }

    public static void setIncludeScreenshots(Context ctx, boolean enabled) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_INCLUDE_SCREENSHOTS, enabled)
            .apply();
    }

    public static boolean isIncludeWhatsApp(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_INCLUDE_WHATSAPP, false);
    }

    public static void setIncludeWhatsApp(Context ctx, boolean enabled) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_INCLUDE_WHATSAPP, enabled)
            .apply();
    }

    public static boolean isChargingOnly(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_CHARGING_ONLY, false);
    }

    public static void setChargingOnly(Context ctx, boolean chargingOnly) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_CHARGING_ONLY, chargingOnly)
            .apply();
    }

    public static int getTotalCopied(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_TOTAL_COPIED, 0);
    }

    public static String[] requiredPermissions(boolean includeVideos) {
        if (Build.VERSION.SDK_INT >= 33) {
            return includeVideos
                ? new String[] { Manifest.permission.READ_MEDIA_IMAGES, Manifest.permission.READ_MEDIA_VIDEO }
                : new String[] { Manifest.permission.READ_MEDIA_IMAGES };
        }
        return new String[] { Manifest.permission.READ_EXTERNAL_STORAGE };
    }

    public static boolean hasPermissions(Context ctx, boolean includeVideos) {
        for (String perm : requiredPermissions(includeVideos)) {
            if (ctx.checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED) {
                return false;
            }
        }
        return true;
    }

    /**
     * Copies any not-yet-backed-up photos/videos into `<vaultRoot>/Photos/<Source>/YYYY/MM/<filename>`.
     */
    public static int backupNewMedia(Context ctx, File vaultRoot) {
        boolean includeVideos = isIncludeVideos(ctx);
        if (!hasPermissions(ctx, includeVideos)) {
            return 0;
        }
        SharedPreferences sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        Set<String> seen = new HashSet<>(sp.getStringSet(KEY_UPLOADED_IDS, new HashSet<>()));
        int initialSeenSize = seen.size();
        int copied = 0;

        copied += scanCollection(ctx, MediaStore.Images.Media.EXTERNAL_CONTENT_URI, "img_", "%DCIM/Camera%", "Camera", vaultRoot, seen);
        if (includeVideos) {
            copied += scanCollection(ctx, MediaStore.Video.Media.EXTERNAL_CONTENT_URI, "vid_", "%DCIM/Camera%", "Camera", vaultRoot, seen);
        }
        if (isIncludeScreenshots(ctx)) {
            copied += scanCollection(ctx, MediaStore.Images.Media.EXTERNAL_CONTENT_URI, "scr_", "%Screenshots%", "Screenshots", vaultRoot, seen);
        }
        if (isIncludeWhatsApp(ctx)) {
            copied += scanCollection(ctx, MediaStore.Images.Media.EXTERNAL_CONTENT_URI, "wa_", "%WhatsApp Images%", "WhatsApp", vaultRoot, seen);
        }

        if (copied > 0 || seen.size() != initialSeenSize) {
            int prevTotal = sp.getInt(KEY_TOTAL_COPIED, 0);
            sp.edit()
                .putStringSet(KEY_UPLOADED_IDS, seen)
                .putInt(KEY_TOTAL_COPIED, prevTotal + copied)
                .apply();
        }
        return copied;
    }

    /**
     * Computes 100% local "On This Day" Memories from `<vaultRoot>/Photos` (and legacy `Camera Uploads`).
     */
    public static List<MemoryItem> findOnThisDayMemories(File vaultRoot) {
        List<MemoryItem> memories = new ArrayList<>();
        Calendar now = Calendar.getInstance();
        int curYear = now.get(Calendar.YEAR);
        int curDay = now.get(Calendar.DAY_OF_YEAR);

        List<File> all = listVaultMediaFiles(vaultRoot, 1500);
        for (File f : all) {
            Calendar cal = inferFileCalendar(f);
            int y = cal.get(Calendar.YEAR);
            int yearsAgo = curYear - y;
            if (yearsAgo < 1) continue;
            int d = cal.get(Calendar.DAY_OF_YEAR);
            int diff = Math.abs(curDay - d);
            int wrapped = Math.min(diff, 365 - diff);
            if (wrapped <= 3) {
                memories.add(new MemoryItem(f, yearsAgo, y));
            }
        }
        Collections.sort(memories, (a, b) -> Integer.compare(a.yearsAgo, b.yearsAgo));
        return memories;
    }

    public static List<File> listVaultMediaFiles(File vaultRoot, int maxItems) {
        List<File> out = new ArrayList<>();
        walkMedia(new File(vaultRoot, "Photos"), out, maxItems);
        walkMedia(new File(vaultRoot, "Camera Uploads"), out, maxItems);
        Collections.sort(out, (a, b) -> Long.compare(b.lastModified(), a.lastModified()));
        return out;
    }

    private static void walkMedia(File dir, List<File> out, int maxItems) {
        if (dir == null || !dir.isDirectory() || out.size() >= maxItems) return;
        File[] children = dir.listFiles();
        if (children == null) return;
        for (File c : children) {
            if (out.size() >= maxItems) break;
            if (c.isDirectory()) {
                walkMedia(c, out, maxItems);
            } else if (c.isFile() && isPhotoOrVideo(c.getName())) {
                out.add(c);
            }
        }
    }

    private static boolean isPhotoOrVideo(String name) {
        String lower = name.toLowerCase(Locale.US);
        return lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".png")
            || lower.endsWith(".webp") || lower.endsWith(".heic") || lower.endsWith(".gif")
            || lower.endsWith(".mp4") || lower.endsWith(".mov") || lower.endsWith(".mkv");
    }

    private static Calendar inferFileCalendar(File f) {
        Calendar cal = Calendar.getInstance();
        Matcher m = YMD_PATTERN.matcher(f.getName());
        if (m.find()) {
            try {
                int y = Integer.parseInt(m.group(1));
                int mo = Integer.parseInt(m.group(2));
                int d = Integer.parseInt(m.group(3));
                if (mo >= 1 && mo <= 12 && d >= 1 && d <= 31) {
                    cal.set(y, mo - 1, d, 12, 0, 0);
                    return cal;
                }
            } catch (Exception ignored) {
            }
        }
        cal.setTimeInMillis(f.lastModified());
        return cal;
    }

    private static File uniqueDestFile(File dir, String name, long id) {
        File dest = new File(dir, name);
        if (!dest.exists()) {
            return dest;
        }
        int dot = name.lastIndexOf('.');
        String disambiguated = dot > 0
            ? name.substring(0, dot) + "_" + id + name.substring(dot)
            : name + "_" + id;
        return new File(dir, disambiguated);
    }

    private static int scanCollection(
        Context ctx,
        Uri collection,
        String prefix,
        String relPathPattern,
        String sourceSubdir,
        File vaultRoot,
        Set<String> seen
    ) {
        ContentResolver cr = ctx.getContentResolver();
        String[] projection = Build.VERSION.SDK_INT >= 29
            ? new String[] {
                MediaStore.MediaColumns._ID,
                MediaStore.MediaColumns.DISPLAY_NAME,
                MediaStore.MediaColumns.DATE_ADDED,
                MediaStore.MediaColumns.RELATIVE_PATH
            }
            : new String[] {
                MediaStore.MediaColumns._ID,
                MediaStore.MediaColumns.DISPLAY_NAME,
                MediaStore.MediaColumns.DATE_ADDED
            };

        String selection = Build.VERSION.SDK_INT >= 29
            ? MediaStore.MediaColumns.RELATIVE_PATH + " LIKE ?"
            : null;
        String[] selArgs = Build.VERSION.SDK_INT >= 29
            ? new String[] { relPathPattern }
            : null;

        int copied = 0;
        SimpleDateFormat yearFmt = new SimpleDateFormat("yyyy", Locale.US);
        SimpleDateFormat monthFmt = new SimpleDateFormat("MM", Locale.US);
        File baseOut = new File(new File(vaultRoot, "Photos"), sourceSubdir);

        try (Cursor c = cr.query(collection, projection, selection, selArgs, MediaStore.MediaColumns.DATE_ADDED + " DESC")) {
            if (c == null) return 0;
            int idCol = c.getColumnIndexOrThrow(MediaStore.MediaColumns._ID);
            int nameCol = c.getColumnIndexOrThrow(MediaStore.MediaColumns.DISPLAY_NAME);
            int dateCol = c.getColumnIndexOrThrow(MediaStore.MediaColumns.DATE_ADDED);

            while (c.moveToNext() && copied < 50) {
                long id = c.getLong(idCol);
                String key = prefix + id;
                if (seen.contains(key)) continue;

                String name = c.getString(nameCol);
                if (name == null || name.trim().isEmpty()) {
                    name = key + ".bin";
                }
                name = name.replace("/", "_").replace("\\", "_");
                long addedSec = c.getLong(dateCol);
                Date dt = new Date(addedSec > 0 ? addedSec * 1000L : System.currentTimeMillis());
                File monthDir = new File(new File(baseOut, yearFmt.format(dt)), monthFmt.format(dt));
                monthDir.mkdirs();
                File dest = uniqueDestFile(monthDir, name, id);
                if (dest.exists()) {
                    seen.add(key);
                    continue;
                }

                Uri itemUri = ContentUris.withAppendedId(collection, id);
                File tmp = new File(monthDir, ".tmp_" + dest.getName());
                try (InputStream in = cr.openInputStream(itemUri);
                     OutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) continue;
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                    }
                    out.flush();
                } catch (Exception e) {
                    tmp.delete();
                    continue;
                }
                if (tmp.renameTo(dest)) {
                    seen.add(key);
                    copied++;
                } else {
                    tmp.delete();
                }
            }
        } catch (Exception ignored) {
        }
        return copied;
    }
}
