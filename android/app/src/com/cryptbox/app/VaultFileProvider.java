package com.cryptbox.app;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

public class VaultFileProvider extends ContentProvider {
    public static final String AUTHORITY = "com.cryptbox.app.files";

    private File resolveVaultRoot() {
        File defaultRoot = new File(getContext().getFilesDir(), "cryptbox/CryptBox");
        File cfgFile = new File(getContext().getFilesDir(), "cryptbox/config/config.toml");
        if (!cfgFile.isFile()) {
            return defaultRoot;
        }
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(cfgFile), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.startsWith("sync_dir")) {
                    int eq = trimmed.indexOf('=');
                    if (eq > 0) {
                        String val = trimmed.substring(eq + 1).trim();
                        if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
                            val = val.substring(1, val.length() - 1)
                                .replace("\\\\", "\\")
                                .replace("\\\"", "\"");
                        }
                        if (!val.isEmpty()) {
                            return new File(val);
                        }
                    }
                }
            }
        } catch (IOException ignored) {}
        return defaultRoot;
    }

    public static Uri uriForFile(File root, File target) {
        String rootPath = root.getAbsolutePath();
        String targetPath = target.getAbsolutePath();
        if (!targetPath.startsWith(rootPath)) {
            throw new IllegalArgumentException("file outside vault root");
        }
        String rel = targetPath.substring(rootPath.length());
        while (rel.startsWith("/")) {
            rel = rel.substring(1);
        }
        return new Uri.Builder()
            .scheme("content")
            .authority(AUTHORITY)
            .encodedPath(Uri.encode(rel, "/"))
            .build();
    }

    private File resolveSafe(Uri uri) throws FileNotFoundException {
        if (getContext() == null) {
            throw new FileNotFoundException("missing context");
        }
        File root = resolveVaultRoot();
        String rel = uri.getPath();
        if (rel == null || rel.isEmpty()) {
            throw new FileNotFoundException("empty path");
        }
        while (rel.startsWith("/")) {
            rel = rel.substring(1);
        }
        try {
            String rootCanon = root.getCanonicalPath();
            File target = new File(rootCanon, rel);
            String targetCanon = target.getCanonicalPath();
            if (!targetCanon.startsWith(rootCanon + File.separator) || !target.isFile()) {
                throw new FileNotFoundException("invalid file path");
            }
            return target;
        } catch (IOException e) {
            throw new FileNotFoundException(e.getMessage());
        }
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        try {
            File file = resolveSafe(uri);
            String[] cols = (projection != null && projection.length > 0)
                ? projection
                : new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE };
            Object[] values = new Object[cols.length];
            for (int i = 0; i < cols.length; i++) {
                if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) {
                    values[i] = file.getName();
                } else if (OpenableColumns.SIZE.equals(cols[i])) {
                    values[i] = file.length();
                } else {
                    values[i] = null;
                }
            }
            MatrixCursor cursor = new MatrixCursor(cols, 1);
            cursor.addRow(values);
            return cursor;
        } catch (FileNotFoundException e) {
            return null;
        }
    }

    @Override
    public String getType(Uri uri) {
        String path = uri.getLastPathSegment();
        if (path != null) {
            int dot = path.lastIndexOf('.');
            if (dot >= 0 && dot + 1 < path.length()) {
                String ext = path.substring(dot + 1).toLowerCase(Locale.US);
                String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
                if (mime != null) return mime;
            }
        }
        return "application/octet-stream";
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        File file = resolveSafe(uri);
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
