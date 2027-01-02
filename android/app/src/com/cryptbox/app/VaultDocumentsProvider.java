package com.cryptbox.app;

import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract.Document;
import android.provider.DocumentsContract.Root;
import android.provider.DocumentsProvider;
import android.webkit.MimeTypeMap;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/**
 * Storage Access Framework (SAF) DocumentsProvider exposing the local decrypted CryptBox Vault
 * to Android's system Files app and third-party apps when unlocked.
 */
public class VaultDocumentsProvider extends DocumentsProvider {
    private static final String ROOT_ID = "cryptbox_root";
    private static final String ROOT_DOC_ID = ".";

    private static final String[] DEFAULT_ROOT_PROJECTION = new String[] {
        Root.COLUMN_ROOT_ID,
        Root.COLUMN_MIME_TYPES,
        Root.COLUMN_FLAGS,
        Root.COLUMN_ICON,
        Root.COLUMN_TITLE,
        Root.COLUMN_SUMMARY,
        Root.COLUMN_DOCUMENT_ID,
        Root.COLUMN_AVAILABLE_BYTES
    };

    private static final String[] DEFAULT_DOCUMENT_PROJECTION = new String[] {
        Document.COLUMN_DOCUMENT_ID,
        Document.COLUMN_MIME_TYPE,
        Document.COLUMN_DISPLAY_NAME,
        Document.COLUMN_LAST_MODIFIED,
        Document.COLUMN_FLAGS,
        Document.COLUMN_SIZE
    };

    @Override
    public boolean onCreate() {
        return true;
    }

    private boolean isBiometricLocked() {
        Context ctx = getContext();
        if (ctx == null) return true;
        return ctx.getSharedPreferences("cryptbox_security", Context.MODE_PRIVATE)
            .getBoolean("biometric_lock", false);
    }

    private File resolveVaultRoot() throws FileNotFoundException {
        Context ctx = getContext();
        if (ctx == null) {
            throw new FileNotFoundException("missing context");
        }
        File defaultRoot = new File(ctx.getFilesDir(), "cryptbox/CryptBox");
        File cfgFile = new File(ctx.getFilesDir(), "cryptbox/config/config.toml");
        if (cfgFile.isFile()) {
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
                                File f = new File(val);
                                f.mkdirs();
                                return f;
                            }
                        }
                    }
                }
            } catch (IOException ignored) {}
        }
        defaultRoot.mkdirs();
        return defaultRoot;
    }

    private File fileForDocId(String docId) throws FileNotFoundException {
        File root = resolveVaultRoot();
        if (docId == null || docId.isEmpty() || ROOT_DOC_ID.equals(docId)) {
            return root;
        }
        try {
            String rootCanon = root.getCanonicalPath();
            File target = new File(rootCanon, docId);
            String targetCanon = target.getCanonicalPath();
            if (!targetCanon.equals(rootCanon) && !targetCanon.startsWith(rootCanon + File.separator)) {
                throw new FileNotFoundException("path escapes vault root");
            }
            if (!target.exists()) {
                throw new FileNotFoundException("document not found: " + docId);
            }
            return target;
        } catch (IOException e) {
            throw new FileNotFoundException(e.getMessage());
        }
    }

    private String docIdForFile(File root, File file) throws FileNotFoundException {
        try {
            String rootCanon = root.getCanonicalPath();
            String fileCanon = file.getCanonicalPath();
            if (fileCanon.equals(rootCanon)) {
                return ROOT_DOC_ID;
            }
            if (!fileCanon.startsWith(rootCanon + File.separator)) {
                throw new FileNotFoundException("file outside vault root");
            }
            return fileCanon.substring(rootCanon.length() + 1);
        } catch (IOException e) {
            throw new FileNotFoundException(e.getMessage());
        }
    }

    private static String mimeTypeForFile(File f) {
        if (f.isDirectory()) {
            return Document.MIME_TYPE_DIR;
        }
        String name = f.getName();
        int dot = name.lastIndexOf('.');
        if (dot >= 0 && dot + 1 < name.length()) {
            String ext = name.substring(dot + 1).toLowerCase(Locale.US);
            String mime = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
            if (mime != null) return mime;
        }
        return "application/octet-stream";
    }

    private void includeFile(MatrixCursor result, File root, File file) throws FileNotFoundException {
        String docId = docIdForFile(root, file);
        int flags = 0;
        if (file.isDirectory()) {
            if (file.canWrite()) {
                flags |= Document.FLAG_DIR_SUPPORTS_CREATE;
            }
        } else if (file.canWrite()) {
            flags |= Document.FLAG_SUPPORTS_WRITE;
        }
        if (!ROOT_DOC_ID.equals(docId) && file.canWrite()) {
            flags |= Document.FLAG_SUPPORTS_DELETE;
        }

        MatrixCursor.RowBuilder row = result.newRow();
        row.add(Document.COLUMN_DOCUMENT_ID, docId);
        row.add(Document.COLUMN_DISPLAY_NAME, ROOT_DOC_ID.equals(docId) ? "CryptBox Vault" : file.getName());
        row.add(Document.COLUMN_SIZE, file.isDirectory() ? 0L : file.length());
        row.add(Document.COLUMN_MIME_TYPE, mimeTypeForFile(file));
        row.add(Document.COLUMN_LAST_MODIFIED, file.lastModified());
        row.add(Document.COLUMN_FLAGS, flags);
    }

    @Override
    public Cursor queryRoots(String[] projection) throws FileNotFoundException {
        MatrixCursor result = new MatrixCursor(
            projection != null ? projection : DEFAULT_ROOT_PROJECTION
        );
        if (isBiometricLocked()) {
            return result;
        }
        File root = resolveVaultRoot();
        MatrixCursor.RowBuilder row = result.newRow();
        row.add(Root.COLUMN_ROOT_ID, ROOT_ID);
        row.add(Root.COLUMN_DOCUMENT_ID, ROOT_DOC_ID);
        row.add(Root.COLUMN_SUMMARY, "Encrypted Cloud Vault");
        row.add(
            Root.COLUMN_FLAGS,
            Root.FLAG_SUPPORTS_CREATE | Root.FLAG_LOCAL_ONLY
        );
        row.add(Root.COLUMN_TITLE, "CryptBox");
        row.add(Root.COLUMN_MIME_TYPES, "*/*");
        row.add(Root.COLUMN_AVAILABLE_BYTES, root.getFreeSpace());
        row.add(Root.COLUMN_ICON, R.mipmap.ic_launcher);
        return result;
    }

    @Override
    public Cursor queryDocument(String documentId, String[] projection) throws FileNotFoundException {
        if (isBiometricLocked()) {
            throw new FileNotFoundException("CryptBox app lock is enabled");
        }
        MatrixCursor result = new MatrixCursor(
            projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION
        );
        File root = resolveVaultRoot();
        File file = fileForDocId(documentId);
        includeFile(result, root, file);
        return result;
    }

    @Override
    public Cursor queryChildDocuments(String parentDocumentId, String[] projection, String sortOrder)
            throws FileNotFoundException {
        if (isBiometricLocked()) {
            throw new FileNotFoundException("CryptBox app lock is enabled");
        }
        MatrixCursor result = new MatrixCursor(
            projection != null ? projection : DEFAULT_DOCUMENT_PROJECTION
        );
        File root = resolveVaultRoot();
        File parent = fileForDocId(parentDocumentId);
        File[] children = parent.listFiles();
        if (children != null) {
            Arrays.sort(children, (a, b) -> {
                if (a.isDirectory() != b.isDirectory()) return a.isDirectory() ? -1 : 1;
                return a.getName().compareToIgnoreCase(b.getName());
            });
            for (File child : children) {
                includeFile(result, root, child);
            }
        }
        return result;
    }

    @Override
    public ParcelFileDescriptor openDocument(String documentId, String mode, CancellationSignal signal)
            throws FileNotFoundException {
        if (isBiometricLocked()) {
            throw new FileNotFoundException("CryptBox app lock is enabled");
        }
        File file = fileForDocId(documentId);
        int accessMode = ParcelFileDescriptor.parseMode(mode);
        return ParcelFileDescriptor.open(file, accessMode);
    }

    @Override
    public String createDocument(String parentDocumentId, String mimeType, String displayName)
            throws FileNotFoundException {
        if (isBiometricLocked()) {
            throw new FileNotFoundException("CryptBox app lock is enabled");
        }
        if (displayName == null || displayName.trim().isEmpty()
                || displayName.contains("/") || displayName.contains("..")) {
            throw new FileNotFoundException("invalid file name");
        }
        File root = resolveVaultRoot();
        File parent = fileForDocId(parentDocumentId);
        File target = new File(parent, displayName.trim());
        try {
            if (Document.MIME_TYPE_DIR.equals(mimeType)) {
                if (!target.mkdir() && !target.isDirectory()) {
                    throw new FileNotFoundException("could not create directory");
                }
            } else if (!target.createNewFile() && !target.exists()) {
                throw new FileNotFoundException("could not create file");
            }
        } catch (IOException e) {
            throw new FileNotFoundException(e.getMessage());
        }
        return docIdForFile(root, target);
    }

    @Override
    public void deleteDocument(String documentId) throws FileNotFoundException {
        if (isBiometricLocked()) {
            throw new FileNotFoundException("CryptBox app lock is enabled");
        }
        if (ROOT_DOC_ID.equals(documentId)) {
            throw new FileNotFoundException("cannot delete vault root");
        }
        File target = fileForDocId(documentId);
        if (!deleteRecursively(target)) {
            throw new FileNotFoundException("failed to delete " + documentId);
        }
    }

    private static boolean deleteRecursively(File f) {
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) {
                    if (!deleteRecursively(c)) return false;
                }
            }
        }
        return f.delete();
    }
}
