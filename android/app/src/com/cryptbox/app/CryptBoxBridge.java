package com.cryptbox.app;

public final class CryptBoxBridge {
    static {
        System.loadLibrary("cryptbox_jni");
    }

    private CryptBoxBridge() {}

    public static native void nativeInitEnv(String homeDir, String rcloneBin);
    public static native void nativeInitEnvEx(String homeDir, String rcloneBin, String configPass);
    public static native String nativeGetStateJson();
    public static native String nativeInitVault(String syncDir, String password);
    public static native String nativeInitVaultEx(
        String syncDir,
        String password,
        String salt,
        String filenameEnc,
        String filenameEncoding,
        boolean dirEnc
    );
    public static native String nativeGetRecoveryKitJson();
    public static native String nativeAddMega(String name, String user, String pass, String subdir);
    public static native String nativeAddMegaEx(String name, String user, String pass, String twoFa, String subdir);
    public static native String nativeAddCustom(String name, String rcloneType, String subdir, String optsLines);
    public static native String nativeRemoveAccount(String name);
    public static native String nativeToggleAccount(String name);
    public static native String nativeResolveConflict(String conflictRel, String choice);
    public static native String nativeUpdateSettings(String bwlimit, int pollSecs, String excludesText);
    public static native String nativeQueryQuotaJson();
    public static native String nativeSync(boolean forceResync);
    public static native String nativeExportBundle(String outPath, String passphrase);
    public static native String nativeImportBundle(String inPath, String passphrase, String syncDir);
    public static native String nativeImportBundleFromUrl(String url, String passphrase, String syncDir);
    public static native String nativeDecodeQrGrayscale(
        byte[] yPlane,
        int width,
        int height,
        int rowStride,
        int pixelStride
    );
    public static native String nativePairReceive(String addrOrUri, String code, String syncDir);
    public static native String nativeSearchPhotosJson(String query, boolean onlyFavorites, boolean onlyVideos);
    public static native String nativeTogglePhotoFavorite(String relPath);
    public static native String nativeListVersionsJson();
    public static native String nativeRestoreVersion(String snapshotId, String relPath);
    public static native String nativeRestoreAllDeleted();
    public static native String nativeEmptyTrash();
    public static native String nativeRemoveAccountEx(String name, boolean migrateFiles, boolean purgeRemote);
    public static native String nativeUpdateAccount(String currentName, String newName, String subdir, String user, String plainPass);
    public static native String nativeListCloudDirJson(String relDir);
    public static native String nativeDownloadCloudItem(String relPath, boolean isDir);
    public static native String nativeListSelectiveFoldersJson();
    public static native String nativeApplySelectiveFolders(String excludedLines, boolean removeLocal);
    public static native String nativeCheckPoolUpdateJson();
    public static native String nativeApplyPoolUpdate();
}
