package com.cryptbox.app;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.BufferedReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final int BG_CANVAS = Color.parseColor("#0D1119");
    private static final int BG_SIDEBAR = Color.parseColor("#10151F");
    private static final int BG_CARD = Color.parseColor("#161D29");
    private static final int BG_CARD_ALT = Color.parseColor("#1C2534");
    private static final int BG_INPUT = Color.parseColor("#111722");
    private static final int BG_BTN_SEC = Color.parseColor("#1C2534");
    private static final int BORDER = Color.parseColor("#263144");
    private static final int BORDER_CONTROL = Color.parseColor("#35445C");
    private static final int TEXT_PRIMARY = Color.parseColor("#F1F5F9");
    private static final int TEXT_MUTED = Color.parseColor("#94A3B8");
    private static final int ACCENT = Color.parseColor("#0EA5E9");
    private static final int ACCENT_LIGHT = Color.parseColor("#38BDF8");
    private static final int ACCENT_FG = Color.parseColor("#FFFFFF");
    private static final int CARD_SELECTED = Color.parseColor("#15273D");
    private static final int EMERALD = Color.parseColor("#22C58B");
    private static final int AMBER = Color.parseColor("#F59E0B");
    private static final int RED = Color.parseColor("#EF4444");
    private static final int[] POOL_COLORS = new int[] {
        Color.parseColor("#22C58B"),
        Color.parseColor("#0EA5E9"),
        Color.parseColor("#38BDF8"),
        Color.parseColor("#14B8A6"),
        Color.parseColor("#F472B6"),
        Color.parseColor("#F59E0B")
    };

    private static final int REQ_EXPORT_BUNDLE = 2001;
    private static final int REQ_IMPORT_BUNDLE = 2002;
    private static final int REQ_SAVE_RECOVERY = 2003;
    private static final int REQ_UPLOAD_FILE = 2004;
    private static final int REQ_SCAN_QR = 2005;
    private static final int REQ_MEDIA_PERMS = 2006;
    private static final int REQ_DEVICE_UNLOCK = 2007;
    private static final int REQ_CAMERA_PERM = 2008;
    private static final String PREFS_SECURITY = "cryptbox_security";
    private static final String KEY_BIOMETRIC_LOCK = "biometric_lock";

    private boolean appUnlocked = true;

    private final ExecutorService executor = Executors.newFixedThreadPool(3);
    private final ExecutorService syncExecutor = Executors.newSingleThreadExecutor();
    private LinearLayout topBar;
    private LinearLayout contentContainer;
    private LinearLayout navBar;
    private int insetLeft = 0;
    private int insetTop = 0;
    private int insetRight = 0;
    private int insetBottom = 0;
    private int activeTab = 0; // 0=Dashboard, 1=Files, 2=Accounts, 3=Pair, 4=Logs
    private int wizardStep = 0; // 0=normal app, 1..4=first-time setup wizard
    private int wizardMode = 0; // 0=New Vault, 1=Connect Existing Device
    private boolean wizardShowAdvanced = false;
    private JSONObject lastState = new JSONObject();
    private JSONObject lastQuota = null;
    private boolean busySync = false;
    private String pendingBundlePassphrase = "";
    private String pendingRecoveryText = "";
    private String wizardRecoveryPw = "";
    private String wizardRecoverySalt = "";
    private String wizardRecoveryText = "";
    private String revealedPw = "";
    private String revealedSalt = "";
    private String revealedText = "";
    private String defaultSyncDir;
    private File vaultRootDir;
    private File currentBrowseDir;
    private boolean filesCloudMode = false;
    private String currentCloudDir = "";
    private JSONArray cloudEntries = new JSONArray();
    private boolean loadingCloudEntries = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        File base = new File(getFilesDir(), "cryptbox");
        vaultRootDir = new File(base, "CryptBox");
        vaultRootDir.mkdirs();
        defaultSyncDir = vaultRootDir.getAbsolutePath();
        currentBrowseDir = vaultRootDir;

        String rcloneBin = new File(getApplicationInfo().nativeLibraryDir, "librclone.so").getAbsolutePath();
        String ksPass = KeystoreHelper.getOrCreateConfigPassword(this);
        CryptBoxBridge.nativeInitEnvEx(base.getAbsolutePath(), rcloneBin, ksPass);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG_CANVAS);

        topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(BG_SIDEBAR);
        topBar.setPadding(dp(18), dp(14), dp(18), dp(14));

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        LinearLayout.LayoutParams lpLogo = new LinearLayout.LayoutParams(dp(34), dp(34));
        lpLogo.rightMargin = dp(12);
        topBar.addView(logo, lpLogo);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.addView(label("CryptBox", 18, TEXT_PRIMARY, true));
        titleCol.addView(label("Encrypted Multi-Account Cloud Pool", 12, TEXT_MUTED, false));
        topBar.addView(titleCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(topBar, matchWrap());
        root.addView(divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        contentContainer = new LinearLayout(this);
        contentContainer.setOrientation(LinearLayout.VERTICAL);
        contentContainer.setPadding(dp(18), dp(18), dp(18), dp(28));
        scroll.addView(contentContainer);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        root.addView(divider());
        navBar = new LinearLayout(this);
        navBar.setOrientation(LinearLayout.HORIZONTAL);
        navBar.setBackgroundColor(BG_SIDEBAR);
        navBar.setPadding(dp(10), dp(8), dp(10), dp(10));
        root.addView(navBar, matchWrap());

        root.setOnApplyWindowInsetsListener((v, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets sys = insets.getInsets(
                    WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout()
                        | WindowInsets.Type.ime()
                );
                insetLeft = sys.left;
                insetTop = sys.top;
                insetRight = sys.right;
                insetBottom = sys.bottom;
            } else {
                insetLeft = insets.getSystemWindowInsetLeft();
                insetTop = insets.getSystemWindowInsetTop();
                insetRight = insets.getSystemWindowInsetRight();
                insetBottom = insets.getSystemWindowInsetBottom();
            }
            applySafeInsets();
            return insets;
        });

        setContentView(root);
        root.requestApplyInsets();
        if (Build.VERSION.SDK_INT >= 30) {
            WindowInsetsController wic = getWindow().getInsetsController();
            if (wic != null) {
                wic.setSystemBarsAppearance(
                    0,
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                );
            }
        }
        if (isBiometricLockEnabled()) {
            appUnlocked = false;
            renderLockScreen();
            promptBiometricUnlock();
        } else {
            refreshState(true);
            handlePairDeepLink(getIntent());
        }
    }

    private boolean isBiometricLockEnabled() {
        return getSharedPreferences(PREFS_SECURITY, Context.MODE_PRIVATE).getBoolean(KEY_BIOMETRIC_LOCK, false);
    }

    private void setBiometricLockEnabled(boolean enabled) {
        getSharedPreferences(PREFS_SECURITY, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_BIOMETRIC_LOCK, enabled)
            .apply();
    }

    private void applySafeInsets() {
        if (topBar != null) {
            topBar.setPadding(dp(18) + insetLeft, dp(14) + insetTop, dp(18) + insetRight, dp(14));
        }
        if (navBar != null) {
            navBar.setPadding(dp(10) + insetLeft, dp(8), dp(10) + insetRight, dp(10) + insetBottom);
        }
        if (contentContainer != null) {
            int extraBottom = (navBar != null && navBar.getVisibility() == View.VISIBLE) ? 0 : insetBottom;
            contentContainer.setPadding(dp(18) + insetLeft, dp(18), dp(18) + insetRight, dp(28) + extraBottom);
        }
    }

    private void renderLockScreen() {
        navBar.setVisibility(View.GONE);
        applySafeInsets();
        contentContainer.removeAllViews();
        LinearLayout card = makeCard();
        card.addView(label("CryptBox Locked", 20, TEXT_PRIMARY, true));
        card.addView(space(6));
        card.addView(label("Authenticate with your fingerprint, face, or device PIN to access your encrypted vault.", 13, TEXT_MUTED, false));
        card.addView(space(14));
        Button unlockBtn = makePrimaryButton("Unlock CryptBox");
        unlockBtn.setOnClickListener(v -> promptBiometricUnlock());
        card.addView(unlockBtn, matchWrap());
        contentContainer.addView(card, cardParams());
    }

    private void promptBiometricUnlock() {
        if (Build.VERSION.SDK_INT >= 29) {
            BiometricPrompt.Builder builder = new BiometricPrompt.Builder(this)
                .setTitle("Unlock CryptBox")
                .setSubtitle("Verify your identity to access your encrypted vault");
            if (Build.VERSION.SDK_INT >= 30) {
                builder.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_WEAK | BiometricManager.Authenticators.DEVICE_CREDENTIAL
                );
            } else {
                builder.setDeviceCredentialAllowed(true);
            }
            BiometricPrompt prompt = builder.build();
            prompt.authenticate(
                new CancellationSignal(),
                getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        runOnUiThread(() -> {
                            appUnlocked = true;
                            refreshState(true);
                            handlePairDeepLink(getIntent());
                        });
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, CharSequence errString) {
                        runOnUiThread(() -> toast("Unlock cancelled: " + errString));
                    }
                }
            );
            return;
        }
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        if (km != null && km.isKeyguardSecure()) {
            Intent intent = km.createConfirmDeviceCredentialIntent("Unlock CryptBox", "Confirm your device PIN or pattern");
            if (intent != null) {
                startActivityForResult(intent, REQ_DEVICE_UNLOCK);
                return;
            }
        }
        appUnlocked = true;
        refreshState(true);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_MEDIA_PERMS) {
            boolean allOk = grantResults.length > 0;
            for (int r : grantResults) {
                if (r != PackageManager.PERMISSION_GRANTED) allOk = false;
            }
            if (allOk) {
                CameraUploadHelper.setEnabled(this, true);
                SyncJobService.schedulePhotoTrigger(this);
                toast("CryptBox Photos auto-backup enabled!");
                render();
            } else {
                CameraUploadHelper.setEnabled(this, false);
                SyncJobService.schedulePhotoTrigger(this);
                toast("Media permission denied — photo backup disabled.");
                render();
            }
        } else if (requestCode == REQ_CAMERA_PERM) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startActivityForResult(new Intent(this, QrScannerActivity.class), REQ_SCAN_QR);
            } else {
                toast("Camera permission denied — enter LAN address or URL manually.");
            }
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handlePairDeepLink(intent);
    }

    private void handlePairDeepLink(Intent intent) {
        if (intent == null || intent.getData() == null) return;
        final String uriStr = intent.getData().toString();
        if (!uriStr.startsWith("cryptbox://pair?")) return;
        new AlertDialog.Builder(this)
            .setTitle("Pair CryptBox Device?")
            .setMessage("Connect to your Desktop CryptBox over LAN using the scanned QR code?\n\n" + uriStr)
            .setPositiveButton("Pair Now", (d, w) -> executor.execute(() -> {
                String res = CryptBoxBridge.nativePairReceive(uriStr, "", defaultSyncDir);
                handleSimpleResult(res, "Paired over LAN! Tap Sync Now.", () -> {
                    wizardStep = 0;
                    activeTab = 0;
                });
            }))
            .setNegativeButton("Cancel", null)
            .show();
    }

    private void launchQrScanner() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] { Manifest.permission.CAMERA }, REQ_CAMERA_PERM);
            return;
        }
        startActivityForResult(new Intent(this, QrScannerActivity.class), REQ_SCAN_QR);
    }

    private void showHttpBundleImportDialog(final String url) {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(20), dp(12), dp(20), dp(4));
        TextView urlLabel = label("Source: " + url, 12, TEXT_MUTED, false);
        layout.addView(urlLabel);
        layout.addView(space(10));
        final EditText passIn = makeInput("Bundle Passphrase", true);
        layout.addView(passIn);

        new AlertDialog.Builder(this)
            .setTitle("Import .cryptbox Over HTTP LAN")
            .setView(layout)
            .setPositiveButton("Download & Import", (d, w) -> {
                final String pass = passIn.getText().toString();
                if (pass.isEmpty()) {
                    toast("Enter the bundle passphrase");
                    return;
                }
                executor.execute(() -> {
                    String res = CryptBoxBridge.nativeImportBundleFromUrl(url, pass, defaultSyncDir);
                    handleSimpleResult(res, "Imported .cryptbox over HTTP LAN! Tap Sync Now.", () -> {
                        wizardStep = 0;
                        activeTab = 0;
                    });
                });
            })
            .setNegativeButton("Cancel", null)
            .show();
    }

    private void refreshState(boolean fetchQuota) {
        executor.execute(() -> {
            String raw = CryptBoxBridge.nativeGetStateJson();
            try {
                JSONObject st = new JSONObject(raw);
                runOnUiThread(() -> {
                    lastState = st;
                    boolean initialized = st.optBoolean("initialized", false);
                    if (!initialized && wizardStep == 0) {
                        wizardStep = 1;
                    }
                    render();
                });
                JSONArray accs = st.optJSONArray("accounts");
                if (fetchQuota && st.optBoolean("initialized", false) && accs != null && accs.length() > 0) {
                    String qRaw = CryptBoxBridge.nativeQueryQuotaJson();
                    JSONObject qObj = new JSONObject(qRaw);
                    if (!qObj.has("error") || qObj.optJSONArray("accounts") != null) {
                        runOnUiThread(() -> {
                            lastQuota = qObj;
                            render();
                        });
                    }
                }
            } catch (Exception e) {
                runOnUiThread(() -> toast("State error: " + e.getMessage()));
            }
        });
    }

    private void render() {
        if (!appUnlocked) {
            renderLockScreen();
            return;
        }
        contentContainer.removeAllViews();
        boolean initialized = lastState.optBoolean("initialized", false);
        if (!initialized || wizardStep > 0) {
            navBar.setVisibility(View.GONE);
            applySafeInsets();
            renderSetupWizard();
            return;
        }
        navBar.setVisibility(View.VISIBLE);
        applySafeInsets();
        renderNavBar();
        switch (activeTab) {
            case 0: renderDashboard(); break;
            case 1: renderFiles(); break;
            case 2: renderAccounts(); break;
            case 3: renderPair(); break;
            default: renderLogs(); break;
        }
    }

    private void renderNavBar() {
        navBar.removeAllViews();
        String[] labels = new String[] { "Home", "Files", "Accounts", "Pair", "Logs" };
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            boolean active = (activeTab == idx);
            TextView tv = label(labels[i], 12, active ? ACCENT_LIGHT : TEXT_MUTED, active);
            tv.setGravity(Gravity.CENTER);
            tv.setMinHeight(dp(48));
            tv.setPadding(dp(4), dp(10), dp(4), dp(10));
            if (active) {
                tv.setBackground(roundRect(CARD_SELECTED, Color.argb(120, 56, 189, 248), 10, 1));
            }
            tv.setOnClickListener(v -> {
                activeTab = idx;
                render();
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lp.setMargins(dp(3), 0, dp(3), 0);
            navBar.addView(tv, lp);
        }
    }

    private void renderSetupWizard() {
        HorizontalScrollView hsv = new HorizontalScrollView(this);
        LinearLayout strip = new LinearLayout(this);
        strip.setOrientation(LinearLayout.HORIZONTAL);
        strip.setGravity(Gravity.CENTER_VERTICAL);
        strip.setPadding(dp(10), dp(10), dp(10), dp(10));
        strip.setBackground(roundRect(BG_CARD_ALT, BORDER, 10, 1));
        String[] steps = { "1. Encryption", "2. Recovery Kit", "3. Account", "4. Finish" };
        for (int i = 0; i < steps.length; i++) {
            int s = i + 1;
            int col = wizardStep == s ? ACCENT : (wizardStep > s ? EMERALD : TEXT_MUTED);
            strip.addView(makePill(steps[i], col));
            if (i < steps.length - 1) strip.addView(label(" → ", 11, TEXT_MUTED, true));
        }
        hsv.addView(strip);
        contentContainer.addView(hsv, cardParams());

        if (wizardStep <= 1) {
            renderWizardStep1();
        } else if (wizardStep == 2) {
            renderWizardStep2();
        } else if (wizardStep == 3) {
            renderWizardStep3();
        } else {
            renderWizardStep4();
        }
    }

    private void renderWizardStep1() {
        // Mode switcher: New Vault vs Connect Existing Device
        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        Button newBtn = (wizardMode == 0) ? makePrimaryButton("Set Up New Vault") : makeSecondaryButton("Set Up New Vault");
        Button pairBtn = (wizardMode == 1) ? makePrimaryButton("Connect Existing") : makeSecondaryButton("Connect Existing");
        newBtn.setOnClickListener(v -> { wizardMode = 0; render(); });
        pairBtn.setOnClickListener(v -> { wizardMode = 1; render(); });
        LinearLayout.LayoutParams mlp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        mlp1.rightMargin = dp(8);
        modeRow.addView(newBtn, mlp1);
        modeRow.addView(pairBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        contentContainer.addView(modeRow, cardParams());

        if (wizardMode == 0) {
            LinearLayout card1 = makeCard();
            card1.addView(label("Create Encrypted Vault", 18, TEXT_PRIMARY, true));
            card1.addView(space(4));
            card1.addView(label("Engine: " + lastState.optString("rcloneVersion", "rclone"), 12, ACCENT, false));
            card1.addView(space(6));
            card1.addView(label("Leave password blank to auto-generate a strong 32-character random key. You will back it up on the next screen.", 12, TEXT_MUTED, false));
            card1.addView(space(10));

            final EditText passInput = makeInput("Vault Password (blank = auto 32-char key)", true);
            final EditText confirmInput = makeInput("Confirm Password (if custom)", true);
            final EditText saltInput = makeInput("Optional Vault Salt (blank = auto random)", true);
            final CheckBox showSecrets = new CheckBox(this);
            showSecrets.setText("Show password & salt");
            showSecrets.setTextColor(TEXT_MUTED);
            showSecrets.setOnCheckedChangeListener((b, checked) -> {
                int mode = checked
                    ? (InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
                    : (InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
                passInput.setInputType(mode);
                confirmInput.setInputType(mode);
                saltInput.setInputType(mode);
            });

            card1.addView(passInput);
            card1.addView(space(8));
            card1.addView(confirmInput);
            card1.addView(space(8));
            card1.addView(showSecrets);
            card1.addView(space(8));

            final Spinner fnEncSpinner = makeSpinner(new String[] { "standard", "obfuscate", "off" });
            final Spinner fnCodingSpinner = makeSpinner(new String[] { "base32", "base64", "base32768" });
            final CheckBox dirEnc = new CheckBox(this);
            dirEnc.setText("Encrypt folder names in cloud storage");
            dirEnc.setTextColor(TEXT_PRIMARY);
            dirEnc.setChecked(true);

            Button advToggle = makeSecondaryButton(wizardShowAdvanced ? "Hide Advanced Encryption Options" : "Advanced Encryption Options (Defaults Recommended)");
            advToggle.setOnClickListener(v -> {
                wizardShowAdvanced = !wizardShowAdvanced;
                render();
            });
            card1.addView(advToggle, matchWrap());

            if (wizardShowAdvanced) {
                card1.addView(space(8));
                card1.addView(saltInput);
                card1.addView(space(8));
                card1.addView(label("Filename Encryption", 12, TEXT_MUTED, false));
                card1.addView(fnEncSpinner, matchWrap());
                card1.addView(space(6));
                card1.addView(label("Filename Encoding", 12, TEXT_MUTED, false));
                card1.addView(fnCodingSpinner, matchWrap());
                card1.addView(space(6));
                card1.addView(dirEnc);
            }
            card1.addView(space(12));

            Button createBtn = makePrimaryButton("Create Vault & Show Recovery Kit");
            createBtn.setOnClickListener(v -> {
                String pw = passInput.getText().toString();
                String cf = confirmInput.getText().toString();
                if (!pw.isEmpty() && !pw.equals(cf)) {
                    toast("Password and confirmation do not match");
                    return;
                }
                String salt = wizardShowAdvanced ? saltInput.getText().toString() : "";
                String fEnc = wizardShowAdvanced ? fnEncSpinner.getSelectedItem().toString() : "standard";
                String fCod = wizardShowAdvanced ? fnCodingSpinner.getSelectedItem().toString() : "base32";
                boolean dEnc = !wizardShowAdvanced || dirEnc.isChecked();
                executor.execute(() -> {
                    String raw = CryptBoxBridge.nativeInitVaultEx(defaultSyncDir, pw, salt, fEnc, fCod, dEnc);
                    runOnUiThread(() -> {
                        try {
                            JSONObject obj = new JSONObject(raw);
                            if (obj.optBoolean("ok", false)) {
                                wizardRecoveryPw = obj.optString("recoveryPassword", "");
                                wizardRecoverySalt = obj.optString("recoverySalt", "");
                                wizardRecoveryText = obj.optString("recoveryText", "");
                                wizardStep = 2;
                                toast("Vault created! Save your Recovery Kit.");
                                refreshState(false);
                            } else {
                                toast("Init failed: " + obj.optString("error", "unknown"));
                            }
                        } catch (Exception e) {
                            toast("Init error: " + e.getMessage());
                        }
                    });
                });
            });
            card1.addView(createBtn, matchWrap());
            contentContainer.addView(card1, cardParams());
            return;
        }

        LinearLayout lanCard = makeCard();
        LinearLayout lhdr = new LinearLayout(this);
        lhdr.setOrientation(LinearLayout.HORIZONTAL);
        lhdr.setGravity(Gravity.CENTER_VERTICAL);
        lhdr.addView(label("Easy 10-Second LAN Pair", 17, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        lhdr.addView(makePill("One-Time Code", ACCENT));
        lanCard.addView(lhdr);
        lanCard.addView(space(6));
        lanCard.addView(label("Scan the Desktop QR code or enter IP:PORT + 6-digit code from Multi-Device on your PC.", 12, TEXT_MUTED, false));
        lanCard.addView(space(8));
        final EditText addrIn = makeInput("192.168.1.10:47999 or cryptbox://pair?...", false);
        final EditText codeIn = makeInput("6-digit code (optional if in URI)", false);
        lanCard.addView(addrIn);
        lanCard.addView(space(6));
        lanCard.addView(codeIn);
        lanCard.addView(space(10));
        Button lanBtn = makePrimaryButton("Connect & Pair Over LAN");
        lanBtn.setOnClickListener(v -> executor.execute(() -> {
            String res = CryptBoxBridge.nativePairReceive(
                addrIn.getText().toString(),
                codeIn.getText().toString(),
                defaultSyncDir
            );
            handleSimpleResult(res, "Paired over LAN! Tap Sync Now.", () -> {
                wizardStep = 0;
                activeTab = 0;
            });
        }));
        lanCard.addView(lanBtn, matchWrap());
        lanCard.addView(space(6));
        Button scanBtn = makeSecondaryButton("Scan QR Code");
        scanBtn.setOnClickListener(v -> launchQrScanner());
        lanCard.addView(scanBtn, matchWrap());
        contentContainer.addView(lanCard, cardParams());

        LinearLayout card2 = makeCard();
        LinearLayout hdr = new LinearLayout(this);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        hdr.addView(label("Import .cryptbox Bundle", 17, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        hdr.addView(makePill("Argon2id + AES-GCM", EMERALD));
        card2.addView(hdr);
        card2.addView(space(6));
        card2.addView(label("Import an encrypted .cryptbox bundle from a local file or an HTTP LAN QR/URL.", 13, TEXT_MUTED, false));
        card2.addView(space(10));
        final EditText importPass = makeInput("Bundle Passphrase", true);
        final EditText importUrl = makeInput("Optional HTTP LAN URL (http://192.168.x.x:port/.../vault.cryptbox)", false);
        card2.addView(importPass);
        card2.addView(space(8));
        card2.addView(importUrl);
        card2.addView(space(10));
        Button impUrlBtn = makePrimaryButton("Download & Import Over HTTP LAN");
        impUrlBtn.setOnClickListener(v -> {
            final String url = importUrl.getText().toString().trim();
            final String pass = importPass.getText().toString();
            if (url.isEmpty()) {
                toast("Enter the HTTP LAN URL or scan its QR code");
                return;
            }
            if (pass.isEmpty()) {
                toast("Enter the bundle passphrase first");
                return;
            }
            executor.execute(() -> {
                String res = CryptBoxBridge.nativeImportBundleFromUrl(url, pass, defaultSyncDir);
                handleSimpleResult(res, "Imported .cryptbox over HTTP LAN! Tap Sync Now.", () -> {
                    wizardStep = 0;
                    activeTab = 0;
                });
            });
        });
        card2.addView(impUrlBtn, matchWrap());
        card2.addView(space(8));
        Button impBtn = makeSecondaryButton("Choose .cryptbox File & Pair");
        impBtn.setOnClickListener(v -> {
            pendingBundlePassphrase = importPass.getText().toString();
            if (pendingBundlePassphrase.isEmpty()) {
                toast("Enter the bundle passphrase first");
                return;
            }
            launchOpenBundle();
        });
        card2.addView(impBtn, matchWrap());
        contentContainer.addView(card2, cardParams());
    }

    private void renderWizardStep2() {
        LinearLayout warn = makeAlertCard(AMBER);
        warn.addView(label("Save Your Recovery Kit Now", 16, AMBER, true));
        warn.addView(space(4));
        warn.addView(label("Without this password + salt (or an exported .cryptbox bundle), your cloud files cannot be decrypted if this phone is lost.", 12, TEXT_PRIMARY, false));
        contentContainer.addView(warn, cardParams());

        LinearLayout card = makeCard();
        card.addView(label("Vault Password", 12, TEXT_MUTED, false));
        TextView pwView = label(wizardRecoveryPw, 13, TEXT_PRIMARY, true);
        pwView.setTypeface(Typeface.MONOSPACE);
        pwView.setTextIsSelectable(true);
        card.addView(pwView);
        card.addView(space(8));

        card.addView(label("Vault Salt (password2)", 12, TEXT_MUTED, false));
        TextView saltView = label(wizardRecoverySalt, 13, TEXT_PRIMARY, true);
        saltView.setTypeface(Typeface.MONOSPACE);
        saltView.setTextIsSelectable(true);
        card.addView(saltView);
        card.addView(space(12));

        Button copyBtn = makePrimaryButton("Copy Recovery Kit");
        copyBtn.setOnClickListener(v -> copyText("CryptBox Recovery Kit", wizardRecoveryText));
        card.addView(copyBtn, matchWrap());
        card.addView(space(8));

        Button saveBtn = makeSecondaryButton("Save Recovery Sheet (.txt)");
        saveBtn.setOnClickListener(v -> launchSaveRecovery(wizardRecoveryText));
        card.addView(saveBtn, matchWrap());
        card.addView(space(12));

        final CheckBox confirmed = new CheckBox(this);
        confirmed.setText("I have safely saved my Recovery Key");
        confirmed.setTextColor(TEXT_PRIMARY);
        card.addView(confirmed);
        card.addView(space(10));

        final Button nextBtn = makePrimaryButton("Continue to Cloud Accounts →");
        nextBtn.setEnabled(false);
        confirmed.setOnCheckedChangeListener((b, c) -> nextBtn.setEnabled(c));
        nextBtn.setOnClickListener(v -> {
            wizardStep = 3;
            render();
        });
        card.addView(nextBtn, matchWrap());
        contentContainer.addView(card, cardParams());
    }

    private void renderWizardStep3() {
        JSONArray accounts = lastState.optJSONArray("accounts");
        int count = accounts == null ? 0 : accounts.length();
        LinearLayout card = makeCard();
        card.addView(label("Connect Your Cloud Storage", 18, TEXT_PRIMARY, true));
        card.addView(space(6));
        card.addView(label("Connected accounts: " + count, 13, count > 0 ? EMERALD : TEXT_MUTED, false));
        card.addView(space(10));
        Button addMega = makePrimaryButton("+ Add MEGA Account (supports 2FA)");
        addMega.setOnClickListener(v -> showAddMegaDialog());
        card.addView(addMega, matchWrap());
        card.addView(space(8));
        Button addCustom = makeSecondaryButton("+ Add Custom rclone Backend");
        addCustom.setOnClickListener(v -> showAddCustomDialog());
        card.addView(addCustom, matchWrap());
        card.addView(space(14));
        Button nextBtn = makePrimaryButton(count > 0 ? "Continue to Finish →" : "Skip for Now →");
        nextBtn.setOnClickListener(v -> {
            wizardStep = 4;
            render();
        });
        card.addView(nextBtn, matchWrap());
        contentContainer.addView(card, cardParams());
    }

    private void renderWizardStep4() {
        LinearLayout card = makeCard();
        card.addView(label("Ready to Sync!", 18, TEXT_PRIMARY, true));
        card.addView(space(8));
        card.addView(label("Encryption: XSalsa20/Poly1305 contents + AES-256-EME filenames", 13, EMERALD, false));
        card.addView(label("Sync Folder: " + lastState.optString("syncDir", defaultSyncDir), 12, TEXT_MUTED, false));
        card.addView(space(12));
        Button finishBtn = makePrimaryButton("Open Dashboard");
        finishBtn.setOnClickListener(v -> {
            wizardStep = 0;
            activeTab = 0;
            render();
        });
        card.addView(finishBtn, matchWrap());
        contentContainer.addView(card, cardParams());
    }

    private void renderDashboard() {
        JSONObject st = lastState.optJSONObject("status");
        if (st == null) st = new JSONObject();
        String stateKey = st.optString("state", "idle");
        int totalSyncs = st.optInt("total_syncs", 0);
        boolean neverSynced = "idle".equals(stateKey) && totalSyncs == 0;
        String statusLabel = busySync ? "Syncing..." : (neverSynced ? "Ready to Sync" : friendlyState(stateKey));
        int statusColor = busySync ? ACCENT : (neverSynced ? ACCENT : stateColor(stateKey));

        if (lastState.optBoolean("needsResync", false)) {
            LinearLayout resyncCard = makeAlertCard(ACCENT);
            resyncCard.addView(label("Ignore patterns changed — next sync will auto-resync.", 12, ACCENT, true));
            contentContainer.addView(resyncCard, cardParams());
        }

        renderConflictsCard(st.optJSONArray("conflicts"));

        // Hero Sync Card
        LinearLayout hero = makeCard();
        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);
        topRow.addView(makePill("● " + statusLabel, statusColor));
        topRow.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1f));
        topRow.addView(label("Syncs: " + st.optInt("total_syncs", 0), 12, TEXT_MUTED, false));
        hero.addView(topRow);
        hero.addView(space(8));
        hero.addView(label(st.optString("message", "Ready"), 13, TEXT_MUTED, false));
        hero.addView(space(4));
        String bw = lastState.optString("bwlimit", "");
        hero.addView(label("Folder: " + lastState.optString("syncDir", defaultSyncDir) + (bw.isEmpty() ? "" : " • Limit " + bw), 11, TEXT_MUTED, false));
        hero.addView(space(12));
        Button syncBtn = makePrimaryButton(busySync ? "Syncing Encrypted Vault..." : "Sync Now");
        syncBtn.setEnabled(!busySync);
        syncBtn.setOnClickListener(v -> startSync(false));
        hero.addView(syncBtn, matchWrap());
        contentContainer.addView(hero, cardParams());

        // Pool Capacity Card
        LinearLayout poolCard = makeCard();
        LinearLayout ph = new LinearLayout(this);
        ph.setOrientation(LinearLayout.HORIZONTAL);
        ph.setGravity(Gravity.CENTER_VERTICAL);
        ph.addView(label("Combined Encrypted Storage Pool", 15, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button refBtn = makeSecondaryButton("Refresh");
        refBtn.setOnClickListener(v -> refreshState(true));
        LinearLayout.LayoutParams refLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        refLp.leftMargin = dp(10);
        ph.addView(refBtn, refLp);
        poolCard.addView(ph);
        poolCard.addView(space(10));

        JSONArray accounts = lastState.optJSONArray("accounts");
        if (accounts == null || accounts.length() == 0) {
            poolCard.addView(label("No cloud accounts connected yet.", 14, TEXT_PRIMARY, true));
            poolCard.addView(space(4));
            poolCard.addView(label("Connect MEGA, WebDAV, S3, or other remotes to merge your encrypted storage pool.", 12, TEXT_MUTED, false));
            poolCard.addView(space(10));
            Button addAccBtn = makePrimaryButton("Connect Cloud Account");
            addAccBtn.setOnClickListener(v -> { activeTab = 2; render(); });
            poolCard.addView(addAccBtn, matchWrap());
        } else if (lastQuota != null && lastQuota.optLong("total_bytes", 0) > 0) {
            long used = lastQuota.optLong("used_bytes", 0);
            long total = lastQuota.optLong("total_bytes", 0);
            long free = lastQuota.optLong("free_bytes", 0);
            int count = lastQuota.optInt("known_count", 0);
            poolCard.addView(label(formatBytes(used) + " used of " + formatBytes(total), 20, TEXT_PRIMARY, true));
            poolCard.addView(label(formatBytes(free) + " Free across " + plural(count, "account", "accounts"), 12, TEXT_MUTED, false));
            poolCard.addView(space(8));
            poolCard.addView(makeBar((float) used / (float) total, ACCENT, 10));
            poolCard.addView(space(10));
            JSONArray qAccs = lastQuota.optJSONArray("accounts");
            if (qAccs != null) {
                for (int i = 0; i < qAccs.length(); i++) {
                    JSONObject q = qAccs.optJSONObject(i);
                    if (q == null) continue;
                    LinearLayout mini = makeMiniCard();
                    int col = POOL_COLORS[i % POOL_COLORS.length];
                    long qu = q.optLong("used_bytes", 0);
                    long qt = q.optLong("total_bytes", 0);
                    String err = q.optString("error", "");
                    LinearLayout mHdr = new LinearLayout(this);
                    mHdr.setOrientation(LinearLayout.HORIZONTAL);
                    mHdr.setGravity(Gravity.CENTER_VERTICAL);
                    mHdr.addView(label("● ", 13, (!err.isEmpty() && !err.equals("null")) ? RED : col, true));
                    mHdr.addView(label(q.optString("name") + " (" + q.optString("provider") + ")", 13, TEXT_PRIMARY, true));
                    mini.addView(mHdr);
                    if (!err.isEmpty() && !err.equals("null")) {
                        mini.addView(label(err, 11, RED, false));
                    } else if (qt > 0) {
                        mini.addView(label(formatBytes(qu) + " / " + formatBytes(qt), 11, TEXT_MUTED, false));
                        mini.addView(space(4));
                        mini.addView(makeBar((float) qu / (float) qt, col, 6));
                    }
                    LinearLayout.LayoutParams mlp = matchWrap();
                    mlp.bottomMargin = dp(8);
                    poolCard.addView(mini, mlp);
                }
            }
        } else {
            poolCard.addView(label(plural(accounts.length(), "account", "accounts") + " connected. Tap Refresh to query live quotas.", 13, TEXT_MUTED, false));
        }
        contentContainer.addView(poolCard, cardParams());

        // Background Auto-Sync & Speed Limit Card
        LinearLayout schedCard = makeCard();
        schedCard.addView(label("Background Auto-Sync & Speed Limit", 15, TEXT_PRIMARY, true));
        schedCard.addView(space(8));
        int currentMin = SyncJobService.getIntervalMinutes(this);
        final boolean wifiOnly = SyncJobService.isWifiOnly(this);
        final CheckBox wifiBox = new CheckBox(this);
        wifiBox.setText("Wi-Fi only (unmetered network)");
        wifiBox.setTextColor(TEXT_PRIMARY);
        wifiBox.setChecked(wifiOnly);
        schedCard.addView(wifiBox);
        schedCard.addView(space(6));
        LinearLayout schedRow = new LinearLayout(this);
        schedRow.setOrientation(LinearLayout.HORIZONTAL);
        int[] intervals = { 0, 15, 30, 60 };
        String[] iLabels = { "Off", "15m", "30m", "60m" };
        for (int i = 0; i < intervals.length; i++) {
            final int mins = intervals[i];
            boolean sel = currentMin == mins;
            Button b = sel ? makePrimaryButton(iLabels[i]) : makeSecondaryButton(iLabels[i]);
            b.setOnClickListener(v -> {
                SyncJobService.schedule(this, mins, wifiBox.isChecked());
                toast(mins == 0 ? "Background sync disabled" : "Scheduled sync every " + mins + " min");
                render();
            });
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if (i < intervals.length - 1) blp.rightMargin = dp(6);
            schedRow.addView(b, blp);
        }
        schedCard.addView(schedRow);
        schedCard.addView(space(10));
        final EditText bwInput = makeInput("Speed limit e.g. 5M (blank = unlimited)", false);
        bwInput.setText(bw);
        schedCard.addView(bwInput);
        schedCard.addView(space(6));
        Button saveBw = makeSecondaryButton("Save Speed Limit");
        saveBw.setOnClickListener(v -> executor.execute(() -> {
            String res = CryptBoxBridge.nativeUpdateSettings(bwInput.getText().toString(), 60, "");
            handleSimpleResult(res, "Speed limit saved", null);
        }));
        schedCard.addView(saveBw, matchWrap());
        contentContainer.addView(schedCard, cardParams());

        // CryptBox Photos, Memories & App Lock Card (#26, #32)
        LinearLayout camCard = makeCard();
        LinearLayout camHdr = new LinearLayout(this);
        camHdr.setOrientation(LinearLayout.HORIZONTAL);
        camHdr.setGravity(Gravity.CENTER_VERTICAL);
        camHdr.addView(label("CryptBox Photos & Memories", 15, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        boolean camOn = CameraUploadHelper.isEnabled(this);
        camHdr.addView(makePill(camOn ? "AUTO" : "OFF", camOn ? EMERALD : TEXT_MUTED));
        camCard.addView(camHdr);
        camCard.addView(space(6));
        camCard.addView(label(
            "Instant zero-knowledge backup to 'Photos/Camera/YYYY/MM/' (" + CameraUploadHelper.getTotalCopied(this) + " backed up).",
            12, TEXT_MUTED, false
        ));

        // 100% Local "On This Day" Memories strip (zero cloud AI)
        java.util.List<CameraUploadHelper.MemoryItem> memories = CameraUploadHelper.findOnThisDayMemories(vaultRootDir);
        if (!memories.isEmpty()) {
            camCard.addView(space(8));
            camCard.addView(label("Memories — On This Day (" + memories.size() + ")", 13, ACCENT, true));
            camCard.addView(space(4));
            int shown = 0;
            for (CameraUploadHelper.MemoryItem mem : memories) {
                if (shown++ >= 3) break;
                final File mf = mem.file;
                LinearLayout mRow = new LinearLayout(this);
                mRow.setOrientation(LinearLayout.HORIZONTAL);
                mRow.setGravity(Gravity.CENTER_VERTICAL);
                mRow.addView(makePill(mem.yearsAgo == 1 ? "1 yr ago" : mem.yearsAgo + " yrs ago", ACCENT));
                mRow.addView(space(8));
                mRow.addView(label(mf.getName(), 12, TEXT_PRIMARY, false), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                mRow.setOnClickListener(v -> showFileActionsDialog(mf));
                camCard.addView(mRow);
                camCard.addView(space(4));
            }
        }

        camCard.addView(space(8));
        final CheckBox camToggle = new CheckBox(this);
        camToggle.setText("Instant automatic camera photo backup");
        camToggle.setTextColor(TEXT_PRIMARY);
        camToggle.setChecked(camOn);
        camToggle.setOnCheckedChangeListener((b, checked) -> {
            if (checked) {
                boolean incVid = CameraUploadHelper.isIncludeVideos(this);
                if (!CameraUploadHelper.hasPermissions(this, incVid)) {
                    requestPermissions(CameraUploadHelper.requiredPermissions(incVid), REQ_MEDIA_PERMS);
                } else {
                    CameraUploadHelper.setEnabled(this, true);
                    SyncJobService.schedulePhotoTrigger(this);
                    toast("CryptBox Photos auto-backup enabled!");
                    render();
                }
            } else {
                CameraUploadHelper.setEnabled(this, false);
                SyncJobService.schedulePhotoTrigger(this);
                toast("Photo auto-backup disabled.");
                render();
            }
        });
        camCard.addView(camToggle);

        final CheckBox vidToggle = new CheckBox(this);
        vidToggle.setText("Include videos");
        vidToggle.setTextColor(TEXT_PRIMARY);
        vidToggle.setChecked(CameraUploadHelper.isIncludeVideos(this));
        vidToggle.setOnCheckedChangeListener((b, checked) -> {
            CameraUploadHelper.setIncludeVideos(this, checked);
            if (checked && CameraUploadHelper.isEnabled(this) && !CameraUploadHelper.hasPermissions(this, true)) {
                requestPermissions(CameraUploadHelper.requiredPermissions(true), REQ_MEDIA_PERMS);
            }
        });
        camCard.addView(vidToggle);

        final CheckBox scrToggle = new CheckBox(this);
        scrToggle.setText("Also back up Screenshots (Photos/Screenshots/)");
        scrToggle.setTextColor(TEXT_PRIMARY);
        scrToggle.setChecked(CameraUploadHelper.isIncludeScreenshots(this));
        scrToggle.setOnCheckedChangeListener((b, checked) -> CameraUploadHelper.setIncludeScreenshots(this, checked));
        camCard.addView(scrToggle);

        final CheckBox waToggle = new CheckBox(this);
        waToggle.setText("Also back up WhatsApp Images (Photos/WhatsApp/)");
        waToggle.setTextColor(TEXT_PRIMARY);
        waToggle.setChecked(CameraUploadHelper.isIncludeWhatsApp(this));
        waToggle.setOnCheckedChangeListener((b, checked) -> CameraUploadHelper.setIncludeWhatsApp(this, checked));
        camCard.addView(waToggle);

        final CheckBox chgToggle = new CheckBox(this);
        chgToggle.setText("Only back up while charging");
        chgToggle.setTextColor(TEXT_PRIMARY);
        chgToggle.setChecked(CameraUploadHelper.isChargingOnly(this));
        chgToggle.setOnCheckedChangeListener((b, checked) -> {
            CameraUploadHelper.setChargingOnly(this, checked);
            SyncJobService.schedulePhotoTrigger(this);
        });
        camCard.addView(chgToggle);

        final CheckBox bioToggle = new CheckBox(this);
        bioToggle.setText("Require fingerprint / PIN to unlock CryptBox");
        bioToggle.setTextColor(TEXT_PRIMARY);
        bioToggle.setChecked(isBiometricLockEnabled());
        bioToggle.setOnCheckedChangeListener((b, checked) -> {
            setBiometricLockEnabled(checked);
            toast(checked ? "App lock enabled for next launch." : "App lock disabled.");
        });
        camCard.addView(bioToggle);
        camCard.addView(space(8));

        Button camNowBtn = makeSecondaryButton("Back Up Photos Now");
        camNowBtn.setOnClickListener(v -> {
            boolean incVid = CameraUploadHelper.isIncludeVideos(this);
            if (!CameraUploadHelper.hasPermissions(this, incVid)) {
                requestPermissions(CameraUploadHelper.requiredPermissions(incVid), REQ_MEDIA_PERMS);
                return;
            }
            toast("Scanning Camera, Screenshots & WhatsApp...");
            executor.execute(() -> {
                int added = CameraUploadHelper.backupNewMedia(this, vaultRootDir);
                runOnUiThread(() -> {
                    if (added > 0) {
                        toast("Queued " + plural(added, "photo/video", "photos/videos") + " — syncing now...");
                        startSync(false);
                    } else {
                        toast("Photos are already up to date.");
                        render();
                    }
                });
            });
        });
        camCard.addView(camNowBtn, matchWrap());
        camCard.addView(space(6));
        Button searchPhotosBtn = makeSecondaryButton("Search Photos & Memories (EXIF)");
        searchPhotosBtn.setOnClickListener(v -> showPhotosSearchDialog());
        camCard.addView(searchPhotosBtn, matchWrap());
        contentContainer.addView(camCard, cardParams());

        LinearLayout updCard = makeCard();
        LinearLayout uhdr = new LinearLayout(this);
        uhdr.setOrientation(LinearLayout.HORIZONTAL);
        uhdr.setGravity(Gravity.CENTER_VERTICAL);
        uhdr.addView(label("App Version & Updates", 16, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        String curVer = "1.4.0";
        try {
            curVer = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {}
        uhdr.addView(makePill("v" + curVer, ACCENT));
        updCard.addView(uhdr);
        updCard.addView(space(8));
        final String curVerFinal = curVer;
        Button chkUpdBtn = makeSecondaryButton("Check for Updates");
        chkUpdBtn.setOnClickListener(v -> checkForAppUpdates(curVerFinal));
        updCard.addView(chkUpdBtn, matchWrap());
        contentContainer.addView(updCard, cardParams());

        // Recent Activity Card
        LinearLayout actCard = makeCard();
        actCard.addView(label("Recent Encrypted Activity", 15, TEXT_PRIMARY, true));
        actCard.addView(space(8));
        JSONArray recent = st.optJSONArray("recent_activity");
        if (recent != null && recent.length() > 0) {
            int max = Math.min(5, recent.length());
            for (int i = 0; i < max; i++) {
                JSONObject item = recent.optJSONObject(i);
                if (item == null) continue;
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(0, dp(6), 0, dp(6));
                row.addView(label(item.optString("file"), 13, TEXT_PRIMARY, false), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                row.addView(makePill(item.optString("action"), EMERALD));
                actCard.addView(row);
            }
        } else {
            actCard.addView(label("No files synced yet. Tap 'Sync Now' or add files in the Files tab.", 13, TEXT_MUTED, false));
            actCard.addView(space(8));
            Button filesBtn = makeSecondaryButton("Open Files Tab");
            filesBtn.setOnClickListener(v -> { activeTab = 1; render(); });
            actCard.addView(filesBtn, matchWrap());
        }
        contentContainer.addView(actCard, cardParams());
    }

    private void renderConflictsCard(JSONArray conflicts) {
        if (conflicts == null || conflicts.length() == 0) return;
        LinearLayout card = makeAlertCard(AMBER);
        card.addView(label(plural(conflicts.length(), "Sync Conflict", "Sync Conflicts") + " Detected", 15, AMBER, true));
        card.addView(space(6));
        for (int i = 0; i < conflicts.length(); i++) {
            JSONObject item = conflicts.optJSONObject(i);
            if (item == null) continue;
            final String rel = item.optString("conflict_rel_path");
            LinearLayout mini = makeMiniCard();
            mini.addView(label(item.optString("original_rel_path"), 13, TEXT_PRIMARY, true));
            mini.addView(label("Copy: " + rel + " (" + formatBytes(item.optLong("size_bytes", 0)) + ")", 11, TEXT_MUTED, false));
            mini.addView(space(6));
            LinearLayout btns = new LinearLayout(this);
            btns.setOrientation(LinearLayout.HORIZONTAL);
            Button keepOrig = makePrimaryButton("Keep Local");
            keepOrig.setOnClickListener(v -> resolveConflict(rel, "original"));
            Button keepCloud = makeSecondaryButton("Keep Cloud");
            keepCloud.setOnClickListener(v -> resolveConflict(rel, "conflict"));
            Button keepBoth = makeSecondaryButton("Both");
            keepBoth.setOnClickListener(v -> resolveConflict(rel, "both"));
            LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lp1.rightMargin = dp(4);
            LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            lp2.rightMargin = dp(4);
            btns.addView(keepOrig, lp1);
            btns.addView(keepCloud, lp2);
            btns.addView(keepBoth, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            mini.addView(btns);
            LinearLayout.LayoutParams mlp = matchWrap();
            mlp.bottomMargin = dp(6);
            card.addView(mini, mlp);
        }
        contentContainer.addView(card, cardParams());
    }

    private void resolveConflict(String rel, String choice) {
        executor.execute(() -> {
            String res = CryptBoxBridge.nativeResolveConflict(rel, choice);
            handleSimpleResult(res, "Resolved conflict: " + rel, null);
        });
    }

    private void renderFiles() {
        if (currentBrowseDir == null || !currentBrowseDir.exists()) {
            currentBrowseDir = vaultRootDir;
        }
        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        Button localTabBtn = !filesCloudMode ? makePrimaryButton("Local Files") : makeSecondaryButton("Local Files");
        Button cloudTabBtn = filesCloudMode ? makePrimaryButton("Cloud (On-Demand)") : makeSecondaryButton("Cloud (On-Demand)");
        localTabBtn.setOnClickListener(v -> {
            filesCloudMode = false;
            render();
        });
        cloudTabBtn.setOnClickListener(v -> {
            filesCloudMode = true;
            loadCloudDir(currentCloudDir);
        });
        LinearLayout.LayoutParams mLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        mLp.rightMargin = dp(8);
        modeRow.addView(localTabBtn, mLp);
        modeRow.addView(cloudTabBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        contentContainer.addView(modeRow, cardParams());

        if (filesCloudMode) {
            renderCloudFiles();
            return;
        }

        LinearLayout header = makeCard();
        String relDisplay = currentBrowseDir.equals(vaultRootDir)
            ? "/"
            : currentBrowseDir.getAbsolutePath().replace(vaultRootDir.getAbsolutePath(), "");
        header.addView(label("Vault Files: " + relDisplay, 16, TEXT_PRIMARY, true));
        header.addView(space(8));
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button upload = makePrimaryButton("+ Upload File");
        upload.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_UPLOAD_FILE);
        });
        Button mkdirBtn = makeSecondaryButton("+ Folder");
        mkdirBtn.setOnClickListener(v -> showNewFolderDialog());
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = dp(6);
        row.addView(upload, lp1);
        row.addView(mkdirBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(row);
        header.addView(space(6));
        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        Button selBtn = makeSecondaryButton("Selective Sync");
        selBtn.setOnClickListener(v -> showSelectiveSyncDialog());
        Button trashBtn = makeSecondaryButton("Trash & History");
        trashBtn.setOnClickListener(v -> showTrashHistoryDialog());
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp2.rightMargin = dp(6);
        row2.addView(selBtn, lp2);
        row2.addView(trashBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(row2);
        contentContainer.addView(header, cardParams());

        if (!currentBrowseDir.equals(vaultRootDir)) {
            Button upBtn = makeSecondaryButton("← Up to Parent Folder");
            upBtn.setOnClickListener(v -> {
                File parent = currentBrowseDir.getParentFile();
                if (parent != null && parent.getAbsolutePath().startsWith(vaultRootDir.getAbsolutePath())) {
                    currentBrowseDir = parent;
                    render();
                }
            });
            contentContainer.addView(upBtn, cardParams());
        }

        File[] entries = currentBrowseDir.listFiles();
        if (entries == null || entries.length == 0) {
            LinearLayout empty = makeCard();
            empty.addView(label("This folder is empty. Upload files or tap Sync Now on Home.", 13, TEXT_MUTED, false));
            contentContainer.addView(empty, cardParams());
            return;
        }
        Arrays.sort(entries, (a, b) -> {
            if (a.isDirectory() != b.isDirectory()) return a.isDirectory() ? -1 : 1;
            return a.getName().compareToIgnoreCase(b.getName());
        });
        for (final File f : entries) {
            LinearLayout card = makeMiniCard();
            LinearLayout itemRow = new LinearLayout(this);
            itemRow.setOrientation(LinearLayout.HORIZONTAL);
            itemRow.setGravity(Gravity.CENTER_VERTICAL);
            LinearLayout info = new LinearLayout(this);
            info.setOrientation(LinearLayout.VERTICAL);
            info.addView(label((f.isDirectory() ? "📁 " : "📄 ") + f.getName(), 14, TEXT_PRIMARY, f.isDirectory()));
            info.addView(label(f.isDirectory() ? "Folder" : formatBytes(f.length()), 11, TEXT_MUTED, false));
            itemRow.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            Button del = makeSecondaryButton("Del");
            del.setTextColor(RED);
            del.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle("Delete " + f.getName() + "?")
                .setMessage("This deletes the local copy; next sync will propagate deletion to the cloud.")
                .setPositiveButton("Delete", (d, w) -> {
                    deleteRecursive(f);
                    render();
                    JSONArray accs = lastState.optJSONArray("accounts");
                    if (accs != null && accs.length() > 0 && !busySync) {
                        startSync(false);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show());
            LinearLayout.LayoutParams delLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            delLp.leftMargin = dp(10);
            itemRow.addView(del, delLp);
            card.addView(itemRow);
            card.setOnClickListener(v -> {
                if (f.isDirectory()) {
                    currentBrowseDir = f;
                    render();
                } else {
                    showFileActionsDialog(f);
                }
            });
            LinearLayout.LayoutParams lp = matchWrap();
            lp.bottomMargin = dp(8);
            contentContainer.addView(card, lp);
        }
    }

    private void showFileActionsDialog(File f) {
        new AlertDialog.Builder(this)
            .setTitle(f.getName())
            .setItems(new String[] { "Open File", "Share File" }, (d, which) -> {
                try {
                    Uri uri = VaultFileProvider.uriForFile(vaultRootDir, f);
                    String mime = getContentResolver().getType(uri);
                    if (mime == null) mime = "*/*";
                    if (which == 0) {
                        Intent view = new Intent(Intent.ACTION_VIEW);
                        view.setDataAndType(uri, mime);
                        view.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        startActivity(Intent.createChooser(view, "Open with"));
                    } else {
                        Intent share = new Intent(Intent.ACTION_SEND);
                        share.setType(mime);
                        share.putExtra(Intent.EXTRA_STREAM, uri);
                        share.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        startActivity(Intent.createChooser(share, "Share file"));
                    }
                } catch (Exception e) {
                    toast("Cannot open file: " + e.getMessage());
                }
            })
            .show();
    }

    private void showNewFolderDialog() {
        final EditText input = makeInput("Folder name", false);
        new AlertDialog.Builder(this)
            .setTitle("New Folder")
            .setView(input)
            .setPositiveButton("Create", (d, w) -> {
                String name = input.getText().toString().trim();
                if (name.isEmpty() || name.contains("/") || name.contains("..")) {
                    toast("Invalid folder name");
                    return;
                }
                File nf = new File(currentBrowseDir, name);
                if (nf.mkdirs()) {
                    toast("Created folder " + name);
                } else {
                    toast("Could not create folder");
                }
                render();
            })
            .setNegativeButton("Cancel", null)
            .show();
    }

    private void loadCloudDir(final String relDir) {
        currentCloudDir = relDir == null ? "" : relDir;
        loadingCloudEntries = true;
        render();
        executor.execute(() -> {
            String raw = CryptBoxBridge.nativeListCloudDirJson(currentCloudDir);
            runOnUiThread(() -> {
                loadingCloudEntries = false;
                try {
                    JSONObject obj = new JSONObject(raw);
                    if (obj.optBoolean("ok", false)) {
                        cloudEntries = obj.optJSONArray("entries");
                        if (cloudEntries == null) cloudEntries = new JSONArray();
                    } else {
                        toast("Cloud browse error: " + obj.optString("error", "unknown"));
                    }
                } catch (Exception e) {
                    toast("Cloud browse error: " + e.getMessage());
                }
                render();
            });
        });
    }

    private void renderCloudFiles() {
        LinearLayout header = makeCard();
        String pathLbl = currentCloudDir.isEmpty() ? "/" : "/" + currentCloudDir;
        header.addView(label("Cloud Vault (On-Demand): " + pathLbl, 16, TEXT_PRIMARY, true));
        header.addView(space(4));
        header.addView(label("Tap any cloud-only file to download & open it without mirroring the whole vault.", 12, TEXT_MUTED, false));
        header.addView(space(8));
        LinearLayout btns = new LinearLayout(this);
        btns.setOrientation(LinearLayout.HORIZONTAL);
        Button refreshBtn = makeSecondaryButton(loadingCloudEntries ? "Loading..." : "Refresh Cloud");
        refreshBtn.setEnabled(!loadingCloudEntries);
        refreshBtn.setOnClickListener(v -> loadCloudDir(currentCloudDir));
        Button selBtn = makeSecondaryButton("Selective Sync");
        selBtn.setOnClickListener(v -> showSelectiveSyncDialog());
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = dp(8);
        btns.addView(refreshBtn, lp1);
        btns.addView(selBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(btns);
        contentContainer.addView(header, cardParams());

        if (!currentCloudDir.isEmpty()) {
            Button upBtn = makeSecondaryButton("← Up to Parent Cloud Folder");
            upBtn.setOnClickListener(v -> {
                int slash = currentCloudDir.lastIndexOf('/');
                loadCloudDir(slash > 0 ? currentCloudDir.substring(0, slash) : "");
            });
            contentContainer.addView(upBtn, cardParams());
        }

        if (loadingCloudEntries) {
            LinearLayout loadCard = makeCard();
            loadCard.addView(label("Listing encrypted cloud files...", 13, TEXT_MUTED, false));
            contentContainer.addView(loadCard, cardParams());
            return;
        }
        if (cloudEntries == null || cloudEntries.length() == 0) {
            LinearLayout empty = makeCard();
            empty.addView(label("No cloud files found in this folder.", 13, TEXT_MUTED, false));
            contentContainer.addView(empty, cardParams());
            return;
        }
        for (int i = 0; i < cloudEntries.length(); i++) {
            JSONObject ent = cloudEntries.optJSONObject(i);
            if (ent == null) continue;
            final String name = ent.optString("name");
            final String relPath = ent.optString("relPath");
            final boolean isDir = ent.optBoolean("isDir", false);
            final long size = ent.optLong("size", 0L);
            final boolean isLocal = ent.optBoolean("isLocal", false);

            LinearLayout card = makeMiniCard();
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            LinearLayout info = new LinearLayout(this);
            info.setOrientation(LinearLayout.VERTICAL);
            info.addView(label((isDir ? "📁 " : "📄 ") + name, 14, TEXT_PRIMARY, isDir));
            info.addView(label(isDir ? "Cloud Folder" : formatBytes(size), 11, TEXT_MUTED, false));
            row.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            row.addView(makePill(isLocal ? "Local" : "Cloud Only", isLocal ? EMERALD : ACCENT));
            card.addView(row);
            card.setOnClickListener(v -> {
                if (isDir) {
                    loadCloudDir(relPath);
                } else {
                    toast("Downloading " + name + "...");
                    executor.execute(() -> {
                        String raw = CryptBoxBridge.nativeDownloadCloudItem(relPath, false);
                        runOnUiThread(() -> {
                            try {
                                JSONObject obj = new JSONObject(raw);
                                if (obj.optBoolean("ok", false)) {
                                    File f = new File(obj.optString("localPath"));
                                    showFileActionsDialog(f);
                                    loadCloudDir(currentCloudDir);
                                } else {
                                    toast("Download failed: " + obj.optString("error", "unknown"));
                                }
                            } catch (Exception e) {
                                toast("Download error: " + e.getMessage());
                            }
                        });
                    });
                }
            });
            LinearLayout.LayoutParams lp = matchWrap();
            lp.bottomMargin = dp(8);
            contentContainer.addView(card, lp);
        }
    }

    private void showSelectiveSyncDialog() {
        toast("Loading vault folders...");
        executor.execute(() -> {
            String raw = CryptBoxBridge.nativeListSelectiveFoldersJson();
            runOnUiThread(() -> {
                try {
                    JSONObject obj = new JSONObject(raw);
                    if (!obj.optBoolean("ok", false)) {
                        toast("Error: " + obj.optString("error", "unknown"));
                        return;
                    }
                    JSONArray folders = obj.optJSONArray("folders");
                    JSONArray excluded = obj.optJSONArray("excluded");
                    if (folders == null || folders.length() == 0) {
                        toast("No top-level vault folders found yet.");
                        return;
                    }
                    Set<String> exclSet = new HashSet<>();
                    if (excluded != null) {
                        for (int i = 0; i < excluded.length(); i++) {
                            exclSet.add(excluded.optString(i));
                        }
                    }

                    ScrollView sv = new ScrollView(this);
                    LinearLayout layout = new LinearLayout(this);
                    layout.setOrientation(LinearLayout.VERTICAL);
                    layout.setPadding(dp(20), dp(12), dp(20), dp(8));
                    layout.addView(label("Checked folders sync locally to this phone. Unchecked folders stay cloud-only.", 12, TEXT_MUTED, false));
                    layout.addView(space(8));

                    final List<String> names = new ArrayList<>();
                    final List<CheckBox> boxes = new ArrayList<>();
                    for (int i = 0; i < folders.length(); i++) {
                        String fn = folders.optString(i);
                        names.add(fn);
                        CheckBox cb = new CheckBox(this);
                        cb.setText(fn);
                        cb.setChecked(!exclSet.contains(fn));
                        layout.addView(cb);
                        boxes.add(cb);
                    }
                    layout.addView(space(8));
                    final CheckBox rmLocal = new CheckBox(this);
                    rmLocal.setText("Remove unchecked folders from phone storage");
                    rmLocal.setChecked(true);
                    layout.addView(rmLocal);
                    sv.addView(layout);

                    new AlertDialog.Builder(this)
                        .setTitle("Selective Folder Sync")
                        .setView(sv)
                        .setPositiveButton("Apply", (d, w) -> {
                            StringBuilder sb = new StringBuilder();
                            for (int i = 0; i < names.size(); i++) {
                                if (!boxes.get(i).isChecked()) {
                                    if (sb.length() > 0) sb.append('\n');
                                    sb.append(names.get(i));
                                }
                            }
                            final String exclLines = sb.toString();
                            final boolean delLocal = rmLocal.isChecked();
                            executor.execute(() -> {
                                String res = CryptBoxBridge.nativeApplySelectiveFolders(exclLines, delLocal);
                                handleSimpleResult(res, "Updated Selective Folder Sync!", null);
                            });
                        })
                        .setNegativeButton("Cancel", null)
                        .show();
                } catch (Exception e) {
                    toast("Selective sync error: " + e.getMessage());
                }
            });
        });
    }

    private void checkPoolUpdatesFromCloud() {
        toast("Checking cloud for pool updates...");
        executor.execute(() -> {
            String raw = CryptBoxBridge.nativeCheckPoolUpdateJson();
            runOnUiThread(() -> {
                try {
                    JSONObject obj = new JSONObject(raw);
                    if (!obj.optBoolean("ok", false)) {
                        toast("Pool check failed: " + obj.optString("error", "unknown"));
                        return;
                    }
                    if (!obj.optBoolean("hasUpdate", false)) {
                        toast("Cloud pool accounts are already up to date.");
                        return;
                    }
                    String origin = obj.optString("origin", "another device");
                    StringBuilder msg = new StringBuilder("Verified pool update from " + origin + ":\n\n");
                    JSONArray added = obj.optJSONArray("added");
                    JSONArray updated = obj.optJSONArray("updated");
                    JSONArray removed = obj.optJSONArray("removed");
                    if (added != null && added.length() > 0) msg.append("Added: ").append(added.toString()).append('\n');
                    if (updated != null && updated.length() > 0) msg.append("Updated: ").append(updated.toString()).append('\n');
                    if (removed != null && removed.length() > 0) msg.append("Removed: ").append(removed.toString()).append('\n');

                    new AlertDialog.Builder(this)
                        .setTitle("Pool Account Update")
                        .setMessage(msg.toString().trim())
                        .setPositiveButton("Apply Update", (d, w) -> executor.execute(() -> {
                            String res = CryptBoxBridge.nativeApplyPoolUpdate();
                            handleSimpleResult(res, "Applied pool update! Tap Sync Now.", null);
                        }))
                        .setNegativeButton("Cancel", null)
                        .show();
                } catch (Exception e) {
                    toast("Pool check error: " + e.getMessage());
                }
            });
        });
    }

    private void checkForAppUpdates(final String currentVer) {
        toast("Checking GitHub Releases...");
        executor.execute(() -> {
            HttpURLConnection conn = null;
            try {
                URL url = new URL("https://api.github.com/repos/klevinkona/cryptbox/releases/latest");
                conn = (HttpURLConnection) url.openConnection();
                conn.setConnectTimeout(8000);
                conn.setReadTimeout(8000);
                conn.setRequestProperty("Accept", "application/vnd.github+json");
                conn.setRequestProperty("User-Agent", "CryptBox-Android");
                int code = conn.getResponseCode();
                if (code != 200) {
                    runOnUiThread(() -> toast("Update check failed (HTTP " + code + ")"));
                    return;
                }
                StringBuilder sb = new StringBuilder();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                }
                JSONObject obj = new JSONObject(sb.toString());
                String tag = obj.optString("tag_name", "").replaceFirst("^[vV]", "");
                String htmlUrl = obj.optString("html_url", "https://github.com/klevinkona/cryptbox/releases");
                if (!htmlUrl.startsWith("https://github.com/klevinkona/cryptbox/")) {
                    htmlUrl = "https://github.com/klevinkona/cryptbox/releases";
                }
                final String finalUrl = htmlUrl;
                final boolean newer = isSemverNewer(currentVer, tag);
                runOnUiThread(() -> {
                    if (newer) {
                        new AlertDialog.Builder(this)
                            .setTitle("CryptBox v" + tag + " Available")
                            .setMessage("You are running v" + currentVer + ". Download the latest signed APK from GitHub Releases?")
                            .setPositiveButton("Download Update", (d, w) -> {
                                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(finalUrl));
                                startActivity(i);
                            })
                            .setNegativeButton("Later", null)
                            .show();
                    } else {
                        toast("You are running the latest version (v" + currentVer + ").");
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> toast("Update check error: " + e.getMessage()));
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    private static boolean isSemverNewer(String current, String latest) {
        try {
            String[] a = current.replaceFirst("^[vV]", "").split("[-+]")[0].split("\\.");
            String[] b = latest.replaceFirst("^[vV]", "").split("[-+]")[0].split("\\.");
            for (int i = 0; i < 3; i++) {
                int av = i < a.length ? Integer.parseInt(a[i]) : 0;
                int bv = i < b.length ? Integer.parseInt(b[i]) : 0;
                if (bv != av) return bv > av;
            }
        } catch (Exception ignored) {}
        return false;
    }

    private void showPhotosSearchDialog() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(12), dp(16), dp(8));

        final EditText qInput = makeInput("Search year, camera, city, album, or filename", false);
        root.addView(qInput);
        final Switch favOnly = new Switch(this);
        favOnly.setText("Favorites only");
        favOnly.setTextColor(TEXT_PRIMARY);
        root.addView(favOnly);

        final TextView memSummary = label("", 12, EMERALD, true);
        root.addView(memSummary);
        final LinearLayout resultsBox = new LinearLayout(this);
        resultsBox.setOrientation(LinearLayout.VERTICAL);
        ScrollView sv = new ScrollView(this);
        sv.addView(resultsBox, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(260)));
        root.addView(sv, matchWrap());

        final Runnable runSearch = () -> {
            final String q = qInput.getText().toString().trim();
            final boolean fav = favOnly.isChecked();
            executor.execute(() -> {
                String raw = CryptBoxBridge.nativeSearchPhotosJson(q, fav, false);
                runOnUiThread(() -> {
                    resultsBox.removeAllViews();
                    try {
                        JSONObject obj = new JSONObject(raw);
                        if (!obj.optBoolean("ok", false)) {
                            resultsBox.addView(label("Error: " + obj.optString("error"), 12, RED, false));
                            return;
                        }
                        JSONArray mems = obj.optJSONArray("memories");
                        if (mems != null && mems.length() > 0) {
                            memSummary.setText("Memories: " + mems.optJSONObject(0).optString("title") + " (" + mems.length() + " group(s))");
                        } else {
                            memSummary.setText("Indexed photos: " + obj.optInt("totalCount", 0));
                        }
                        JSONArray items = obj.optJSONArray("items");
                        if (items == null || items.length() == 0) {
                            resultsBox.addView(label("No matching photos found.", 12, TEXT_MUTED, false));
                            return;
                        }
                        int limit = Math.min(items.length(), 40);
                        for (int i = 0; i < limit; i++) {
                            JSONObject it = items.optJSONObject(i);
                            if (it == null) continue;
                            final String rel = it.optString("rel_path");
                            String meta = it.optString("source_album");
                            String cam = it.optString("camera", "");
                            String loc = it.optString("location", "");
                            if (!cam.isEmpty() && !"null".equals(cam)) meta += " • " + cam;
                            if (!loc.isEmpty() && !"null".equals(loc)) meta += " • " + loc;
                            LinearLayout itemCard = makeMiniCard();
                            itemCard.addView(label((it.optBoolean("favorite") ? "★ " : "") + it.optString("filename"), 13, TEXT_PRIMARY, true));
                            itemCard.addView(label(meta + " • " + formatBytes(it.optLong("size_bytes", 0)), 11, TEXT_MUTED, false));
                            itemCard.setOnClickListener(v -> {
                                File target = new File(vaultRootDir, rel);
                                if (target.exists()) showFileActionsDialog(target);
                            });
                            resultsBox.addView(itemCard, matchWrap());
                        }
                    } catch (Exception e) {
                        resultsBox.addView(label("Search error: " + e.getMessage(), 12, RED, false));
                    }
                });
            });
        };

        Button searchBtn = makePrimaryButton("Search");
        searchBtn.setOnClickListener(v -> runSearch.run());
        root.addView(searchBtn, matchWrap());
        favOnly.setOnCheckedChangeListener((b, c) -> runSearch.run());
        runSearch.run();

        new AlertDialog.Builder(this)
            .setTitle("Search Photos & Memories")
            .setView(root)
            .setNegativeButton("Close", null)
            .show();
    }

    private void showTrashHistoryDialog() {
        executor.execute(() -> {
            String raw = CryptBoxBridge.nativeListVersionsJson();
            runOnUiThread(() -> {
                try {
                    JSONObject obj = new JSONObject(raw);
                    JSONArray items = obj.optJSONArray("items");
                    long totalBytes = obj.optLong("totalBytes", 0);
                    LinearLayout root = new LinearLayout(this);
                    root.setOrientation(LinearLayout.VERTICAL);
                    root.setPadding(dp(16), dp(12), dp(16), dp(8));
                    int count = items == null ? 0 : items.length();
                    root.addView(label(count + " snapshot(s) • " + formatBytes(totalBytes), 12, TEXT_MUTED, true));
                    root.addView(space(6));
                    if (items == null || items.length() == 0) {
                        root.addView(label("Trash & version history are empty.", 13, TEXT_MUTED, false));
                    } else {
                        ScrollView sv = new ScrollView(this);
                        LinearLayout list = new LinearLayout(this);
                        list.setOrientation(LinearLayout.VERTICAL);
                        int limit = Math.min(items.length(), 40);
                        for (int i = 0; i < limit; i++) {
                            JSONObject v = items.optJSONObject(i);
                            if (v == null) continue;
                            final String snapId = v.optString("id");
                            final String rel = v.optString("rel_path");
                            boolean deleted = v.optBoolean("is_deleted", false);
                            LinearLayout row = makeMiniCard();
                            row.addView(label((deleted ? "[Deleted] " : "[Version] ") + rel, 13, TEXT_PRIMARY, true));
                            row.addView(label(v.optString("captured_at", snapId) + " • " + formatBytes(v.optLong("size_bytes", 0)), 11, TEXT_MUTED, false));
                            Button restoreBtn = makeSecondaryButton("Restore");
                            restoreBtn.setOnClickListener(btn -> executor.execute(() -> {
                                String res = CryptBoxBridge.nativeRestoreVersion(snapId, rel);
                                runOnUiThread(() -> {
                                    toast(res.contains("\"ok\":true") ? "Restored " + rel : "Restore failed");
                                    render();
                                });
                            }));
                            row.addView(restoreBtn);
                            list.addView(row, matchWrap());
                        }
                        sv.addView(list);
                        root.addView(sv, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(280)));
                    }

                    AlertDialog.Builder b = new AlertDialog.Builder(this)
                        .setTitle("Trash & 30-Day Version History")
                        .setView(root)
                        .setNegativeButton("Close", null);
                    if (count > 0) {
                        b.setPositiveButton("Restore All Deleted", (d, w) -> executor.execute(() -> {
                            String res = CryptBoxBridge.nativeRestoreAllDeleted();
                            runOnUiThread(() -> {
                                toast(res.contains("\"ok\":true") ? "Restored deleted files!" : "Restore all failed");
                                render();
                            });
                        }));
                        b.setNeutralButton("Empty Trash", (d, w) -> executor.execute(() -> {
                            String res = CryptBoxBridge.nativeEmptyTrash();
                            runOnUiThread(() -> {
                                try {
                                    JSONObject r = new JSONObject(res);
                                    toast("Emptied Trash — reclaimed " + formatBytes(r.optLong("reclaimedBytes", 0)));
                                } catch (Exception e) {
                                    toast("Empty Trash complete");
                                }
                                render();
                            });
                        }));
                    }
                    b.show();
                } catch (Exception e) {
                    toast("Could not load Trash: " + e.getMessage());
                }
            });
        });
    }

    private void deleteRecursive(File f) {
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) deleteRecursive(c);
            }
        }
        f.delete();
    }

    private void renderAccounts() {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.addView(label("Pooled Cloud Accounts", 19, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button syncPoolBtn = makeSecondaryButton("Sync Pool");
        syncPoolBtn.setOnClickListener(v -> checkPoolUpdatesFromCloud());
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        spLp.leftMargin = dp(8);
        header.addView(syncPoolBtn, spLp);
        Button addMegaBtn = makePrimaryButton("+ MEGA");
        addMegaBtn.setOnClickListener(v -> showAddMegaDialog());
        LinearLayout.LayoutParams megaLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        megaLp.leftMargin = dp(8);
        header.addView(addMegaBtn, megaLp);
        contentContainer.addView(header, cardParams());

        HorizontalScrollView hsv = new HorizontalScrollView(this);
        LinearLayout pipe = new LinearLayout(this);
        pipe.setOrientation(LinearLayout.HORIZONTAL);
        pipe.setGravity(Gravity.CENTER_VERTICAL);
        pipe.setPadding(dp(10), dp(10), dp(10), dp(10));
        pipe.setBackground(roundRect(BG_CARD_ALT, BORDER, 10, 1));
        JSONArray accounts = lastState.optJSONArray("accounts");
        int count = accounts == null ? 0 : accounts.length();
        pipe.addView(makePill(count + " Accounts", ACCENT));
        pipe.addView(label(" → ", 12, TEXT_MUTED, true));
        pipe.addView(makePill("union (" + lastState.optString("unionPolicy", "mfs") + ")", Color.parseColor("#818CF8")));
        pipe.addView(label(" → ", 12, TEXT_MUTED, true));
        pipe.addView(makePill("XSalsa20 + AES-EME", EMERALD));
        hsv.addView(pipe);
        contentContainer.addView(hsv, cardParams());

        if (accounts == null || accounts.length() == 0) {
            LinearLayout empty = makeCard();
            empty.addView(label("No cloud accounts added yet.", 14, TEXT_MUTED, false));
            contentContainer.addView(empty, cardParams());
        } else {
            for (int i = 0; i < accounts.length(); i++) {
                JSONObject a = accounts.optJSONObject(i);
                if (a == null) continue;
                final String name = a.optString("name");
                boolean enabled = a.optBoolean("enabled", true);

                LinearLayout card = makeCard();
                LinearLayout row1 = new LinearLayout(this);
                row1.setOrientation(LinearLayout.HORIZONTAL);
                row1.setGravity(Gravity.CENTER_VERTICAL);
                row1.addView(label(name, 16, TEXT_PRIMARY, true));
                LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                badgeLp.leftMargin = dp(8);
                row1.addView(makePill(a.optString("provider"), ACCENT), badgeLp);
                row1.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1f));
                row1.addView(makePill(enabled ? "ON" : "OFF", enabled ? EMERALD : TEXT_MUTED));
                card.addView(row1);
                card.addView(space(4));
                card.addView(label(a.optString("upstream"), 12, TEXT_MUTED, false));
                card.addView(space(10));

                LinearLayout actions = new LinearLayout(this);
                actions.setOrientation(LinearLayout.HORIZONTAL);
                Button editBtn = makeSecondaryButton("Edit");
                editBtn.setOnClickListener(v -> showEditAccountDialog(name));
                Button tog = makeSecondaryButton(enabled ? "Disable" : "Enable");
                tog.setOnClickListener(v -> executor.execute(() -> handleSimpleResult(CryptBoxBridge.nativeToggleAccount(name), "Updated " + name, null)));
                Button rem = makeSecondaryButton("Remove");
                rem.setTextColor(RED);
                rem.setOnClickListener(v -> {
                    LinearLayout box = new LinearLayout(this);
                    box.setOrientation(LinearLayout.VERTICAL);
                    box.setPadding(dp(16), dp(8), dp(16), dp(8));
                    final CheckBox migrateChk = new CheckBox(this);
                    migrateChk.setText("Migrate encrypted files to remaining accounts first");
                    migrateChk.setTextColor(TEXT_PRIMARY);
                    migrateChk.setChecked(true);
                    final CheckBox purgeChk = new CheckBox(this);
                    purgeChk.setText("Also delete encrypted vault folder on '" + name + "'");
                    purgeChk.setTextColor(TEXT_PRIMARY);
                    box.addView(migrateChk);
                    box.addView(purgeChk);
                    new AlertDialog.Builder(this)
                        .setTitle("Remove '" + name + "'?")
                        .setView(box)
                        .setPositiveButton("Remove", (d, w) -> executor.execute(() ->
                            handleSimpleResult(
                                CryptBoxBridge.nativeRemoveAccountEx(name, migrateChk.isChecked(), purgeChk.isChecked()),
                                "Removed " + name,
                                null
                            )
                        ))
                        .setNegativeButton("Cancel", null)
                        .show();
                });
                LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                blp.rightMargin = dp(6);
                actions.addView(editBtn, blp);
                LinearLayout.LayoutParams blp2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                blp2.rightMargin = dp(6);
                actions.addView(tog, blp2);
                actions.addView(rem, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                card.addView(actions);
                contentContainer.addView(card, cardParams());
            }
        }

        Button customBtn = makeSecondaryButton("+ Add Custom rclone Backend (pCloud, WebDAV, S3, B2...)");
        customBtn.setOnClickListener(v -> showAddCustomDialog());
        contentContainer.addView(customBtn, cardParams());
    }

    private void showEditAccountDialog(final String currentName) {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(20), dp(14), dp(20), dp(8));
        final EditText nameInput = makeInput("Account name (blank = keep " + currentName + ")", false);
        nameInput.setText(currentName);
        final EditText subdirInput = makeInput("Subfolder (blank = keep current)", false);
        final EditText userInput = makeInput("New email/user (blank = keep current)", false);
        final EditText passInput = makeInput("New password (blank = keep current)", true);
        form.addView(nameInput);
        form.addView(space(10));
        form.addView(subdirInput);
        form.addView(space(10));
        form.addView(userInput);
        form.addView(space(10));
        form.addView(passInput);
        new AlertDialog.Builder(this)
            .setTitle("Edit Account: " + currentName)
            .setView(form)
            .setPositiveButton("Save", (d, w) -> executor.execute(() -> handleSimpleResult(
                CryptBoxBridge.nativeUpdateAccount(
                    currentName,
                    nameInput.getText().toString().trim(),
                    subdirInput.getText().toString().trim(),
                    userInput.getText().toString().trim(),
                    passInput.getText().toString()
                ),
                "Updated " + currentName,
                null
            )))
            .setNegativeButton("Cancel", null)
            .show();
    }

    private void renderPair() {
        // Recovery Kit Card
        LinearLayout kitCard = makeCard();
        LinearLayout kh = new LinearLayout(this);
        kh.setOrientation(LinearLayout.HORIZONTAL);
        kh.setGravity(Gravity.CENTER_VERTICAL);
        kh.addView(label("Vault Recovery Kit", 16, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        kh.addView(makePill("XSalsa20 + AES-EME", ACCENT));
        kitCard.addView(kh);
        kitCard.addView(space(6));
        if (!revealedPw.isEmpty()) {
            kitCard.addView(label("Password: " + revealedPw, 12, TEXT_PRIMARY, false));
            kitCard.addView(label("Salt: " + revealedSalt, 12, TEXT_PRIMARY, false));
            kitCard.addView(space(8));
            Button copy = makePrimaryButton("Copy Kit");
            copy.setOnClickListener(v -> copyText("CryptBox Recovery Kit", revealedText));
            kitCard.addView(copy, matchWrap());
            kitCard.addView(space(6));
            Button save = makeSecondaryButton("Save Recovery Sheet (.txt)");
            save.setOnClickListener(v -> launchSaveRecovery(revealedText));
            kitCard.addView(save, matchWrap());
            kitCard.addView(space(6));
            Button hide = makeSecondaryButton("Hide Keys");
            hide.setOnClickListener(v -> {
                revealedPw = "";
                revealedSalt = "";
                revealedText = "";
                render();
            });
            kitCard.addView(hide, matchWrap());
        } else {
            Button rev = makeSecondaryButton("Reveal Vault Password & Salt");
            rev.setOnClickListener(v -> executor.execute(() -> {
                String raw = CryptBoxBridge.nativeGetRecoveryKitJson();
                runOnUiThread(() -> {
                    try {
                        JSONObject obj = new JSONObject(raw);
                        if (obj.optBoolean("ok", false)) {
                            revealedPw = obj.optString("recoveryPassword", "");
                            revealedSalt = obj.optString("recoverySalt", "");
                            revealedText = obj.optString("recoveryText", "");
                            render();
                        } else {
                            toast("Error: " + obj.optString("error"));
                        }
                    } catch (Exception e) {
                        toast("Error: " + e.getMessage());
                    }
                });
            }));
            kitCard.addView(rev, matchWrap());
        }
        contentContainer.addView(kitCard, cardParams());

        // Export Card
        LinearLayout expCard = makeCard();
        LinearLayout hdr = new LinearLayout(this);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        hdr.addView(label("Export .cryptbox Bundle", 16, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        hdr.addView(makePill("Argon2id + AES-256-GCM", EMERALD));
        expCard.addView(hdr);
        expCard.addView(space(8));
        final EditText expPass = makeInput("Export Passphrase (min 8 chars)", true);
        expCard.addView(expPass);
        expCard.addView(space(10));
        Button expBtn = makePrimaryButton("Export & Save Bundle");
        expBtn.setOnClickListener(v -> {
            pendingBundlePassphrase = expPass.getText().toString();
            if (pendingBundlePassphrase.length() < 8) {
                toast("Passphrase must be at least 8 characters");
                return;
            }
            Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("application/octet-stream");
            intent.putExtra(Intent.EXTRA_TITLE, "vault.cryptbox");
            startActivityForResult(intent, REQ_EXPORT_BUNDLE);
        });
        expCard.addView(expBtn, matchWrap());
        contentContainer.addView(expCard, cardParams());

        // Import Card
        LinearLayout impCard = makeCard();
        impCard.addView(label("Import .cryptbox Bundle", 16, TEXT_PRIMARY, true));
        impCard.addView(space(4));
        impCard.addView(label("Choose a local .cryptbox file or download from Desktop HTTP LAN Share.", 12, TEXT_MUTED, false));
        impCard.addView(space(8));
        final EditText impPass = makeInput("Bundle Passphrase", true);
        final EditText impUrl = makeInput("Optional HTTP LAN URL (http://192.168.x.x:port/.../vault.cryptbox)", false);
        impCard.addView(impPass);
        impCard.addView(space(8));
        impCard.addView(impUrl);
        impCard.addView(space(10));
        Button impUrlBtn = makePrimaryButton("Download & Import Over HTTP LAN");
        impUrlBtn.setOnClickListener(v -> {
            final String url = impUrl.getText().toString().trim();
            final String pass = impPass.getText().toString();
            if (url.isEmpty()) {
                toast("Enter the HTTP LAN URL or scan its QR code");
                return;
            }
            if (pass.isEmpty()) {
                toast("Enter the bundle passphrase first");
                return;
            }
            executor.execute(() -> {
                String res = CryptBoxBridge.nativeImportBundleFromUrl(url, pass, defaultSyncDir);
                handleSimpleResult(res, "Imported .cryptbox over HTTP LAN!", () -> activeTab = 0);
            });
        });
        impCard.addView(impUrlBtn, matchWrap());
        impCard.addView(space(8));
        Button impBtn = makeSecondaryButton("Choose Bundle File & Import");
        impBtn.setOnClickListener(v -> {
            pendingBundlePassphrase = impPass.getText().toString();
            if (pendingBundlePassphrase.isEmpty()) {
                toast("Enter the bundle passphrase first");
                return;
            }
            launchOpenBundle();
        });
        impCard.addView(impBtn, matchWrap());
        contentContainer.addView(impCard, cardParams());

        // Easy LAN Pair Card
        LinearLayout lanCard = makeCard();
        LinearLayout lhdr = new LinearLayout(this);
        lhdr.setOrientation(LinearLayout.HORIZONTAL);
        lhdr.setGravity(Gravity.CENTER_VERTICAL);
        lhdr.addView(label("Easy 10-Second LAN Pair", 16, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        lhdr.addView(makePill("One-Time Code", ACCENT));
        lanCard.addView(lhdr);
        lanCard.addView(space(8));
        final EditText addrIn = makeInput("192.168.1.10:47999 or cryptbox://pair?...", false);
        final EditText codeIn = makeInput("6-digit code (optional if in URI)", false);
        lanCard.addView(addrIn);
        lanCard.addView(space(6));
        lanCard.addView(codeIn);
        lanCard.addView(space(10));
        Button lanBtn = makePrimaryButton("Connect & Pair Over LAN");
        lanBtn.setOnClickListener(v -> executor.execute(() -> {
            String res = CryptBoxBridge.nativePairReceive(
                addrIn.getText().toString(),
                codeIn.getText().toString(),
                defaultSyncDir
            );
            handleSimpleResult(res, "Paired over LAN!", null);
        }));
        lanCard.addView(lanBtn, matchWrap());
        lanCard.addView(space(6));
        Button scanBtn = makeSecondaryButton("Scan QR Code");
        scanBtn.setOnClickListener(v -> launchQrScanner());
        lanCard.addView(scanBtn, matchWrap());
        contentContainer.addView(lanCard, cardParams());
    }

    private void renderLogs() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.addView(label("Sync Logs", 20, TEXT_PRIMARY, true), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button resync = makePrimaryButton("Force Resync");
        resync.setOnClickListener(v -> startSync(true));
        LinearLayout.LayoutParams rsLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rsLp.leftMargin = dp(10);
        bar.addView(resync, rsLp);
        contentContainer.addView(bar, cardParams());

        LinearLayout card = makeCard();
        JSONArray logs = lastState.optJSONArray("logs");
        if (logs == null || logs.length() == 0) {
            card.addView(label("No sync logs yet.", 13, TEXT_MUTED, false));
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < logs.length(); i++) {
                if (i > 0) sb.append('\n');
                sb.append(logs.optString(i));
            }
            TextView tv = label(sb.toString(), 11, TEXT_MUTED, false);
            tv.setTypeface(Typeface.MONOSPACE);
            card.addView(tv);
        }
        contentContainer.addView(card, cardParams());
    }

    private void showAddMegaDialog() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(20), dp(12), dp(20), dp(4));
        EditText name = makeInput("Account Name (e.g. mega1)", false);
        EditText user = makeInput("MEGA Email", false);
        EditText pass = makeInput("MEGA Password", true);
        EditText twoFa = makeInput("Optional 2FA One-Time Code", false);
        EditText subdir = makeInput("Remote Subfolder", false);
        subdir.setText("cryptbox_vault");
        layout.addView(name);
        layout.addView(space(8));
        layout.addView(user);
        layout.addView(space(8));
        layout.addView(pass);
        layout.addView(space(8));
        layout.addView(twoFa);
        layout.addView(space(8));
        layout.addView(subdir);

        new AlertDialog.Builder(this)
            .setTitle("Add MEGA Account")
            .setView(layout)
            .setPositiveButton("Add to Pool", (d, w) -> executor.execute(() -> {
                String res = CryptBoxBridge.nativeAddMegaEx(
                    name.getText().toString(),
                    user.getText().toString(),
                    pass.getText().toString(),
                    twoFa.getText().toString(),
                    subdir.getText().toString()
                );
                handleSimpleResult(res, "MEGA account added!", null);
            }))
            .setNegativeButton("Cancel", null)
            .show();
    }

    private void showAddCustomDialog() {
        final String[] presetLabels = new String[] {
            "Nextcloud / ownCloud (WebDAV)",
            "WebDAV (Generic)",
            "S3 / Cloudflare R2 / Wasabi / MinIO",
            "Backblaze B2",
            "Proton Drive",
            "Koofr",
            "Filen",
            "SSH / SFTP",
            "SMB / Windows Share",
            "FTP / FTPS",
            "Storj",
            "Other rclone backend (68+)"
        };
        final String[] presetTypes = new String[] {
            "webdav", "webdav", "s3", "b2", "protondrive", "koofr", "filen", "sftp", "smb", "ftp", "storj", ""
        };
        final String[] presetOpts = new String[] {
            "url=https://cloud.example.com/remote.php/dav/files/USER/\nvendor=nextcloud\nuser=\npass_plain=",
            "url=https://webdav.example.com/\nvendor=other\nuser=\npass_plain=",
            "provider=Other\nendpoint=https://...\naccess_key_id=\nsecret_access_key=\nregion=auto",
            "account=\nkey=",
            "username=\npassword_plain=\n# 2fa=123456",
            "provider=koofr\nuser=\npassword_plain=",
            "email=\npassword_plain=\napi_key_plain=",
            "host=\nport=22\nuser=\npass_plain=",
            "host=\nuser=\npass_plain=",
            "host=\nport=21\nuser=\npass_plain=\nexplicit_tls=true",
            "access_grant=",
            "# Any rclone backend works! Use *_plain=SECRET to auto-obscure"
        };

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(20), dp(12), dp(20), dp(4));
        Spinner presetSpinner = new Spinner(this);
        ArrayAdapter<String> presetAdapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, presetLabels);
        presetSpinner.setAdapter(presetAdapter);
        EditText name = makeInput("Account Name", false);
        EditText rtype = makeInput("rclone backend (webdav, s3, b2, sftp...)", false);
        EditText subdir = makeInput("Remote Subfolder", false);
        subdir.setText("cryptbox_vault");
        EditText opts = makeInput("KEY=VAL per line (use *_plain=SECRET)", false);
        opts.setSingleLine(false);
        opts.setMinLines(4);
        presetSpinner.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(android.widget.AdapterView<?> parent, View view, int pos, long id) {
                rtype.setText(presetTypes[pos]);
                opts.setText(presetOpts[pos]);
            }
            @Override
            public void onNothingSelected(android.widget.AdapterView<?> parent) {}
        });
        layout.addView(label("Provider Preset", 12, TEXT_MUTED, false));
        layout.addView(presetSpinner);
        layout.addView(space(8));
        layout.addView(name);
        layout.addView(space(8));
        layout.addView(rtype);
        layout.addView(space(8));
        layout.addView(subdir);
        layout.addView(space(8));
        layout.addView(opts);

        new AlertDialog.Builder(this)
            .setTitle("Add Custom rclone Account")
            .setView(layout)
            .setPositiveButton("Add to Pool", (d, w) -> executor.execute(() -> {
                String res = CryptBoxBridge.nativeAddCustom(
                    name.getText().toString(),
                    rtype.getText().toString(),
                    subdir.getText().toString(),
                    opts.getText().toString()
                );
                handleSimpleResult(res, "Custom account added!", null);
            }))
            .setNegativeButton("Cancel", null)
            .show();
    }

    private void startSync(boolean forceResync) {
        if (busySync) return;
        busySync = true;
        render();

        Intent svc = new Intent(this, SyncForegroundService.class);
        svc.putExtra(SyncForegroundService.EXTRA_TEXT, forceResync ? "Running full encrypted resync..." : "Syncing encrypted vault...");
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        } catch (Exception ignored) {}

        syncExecutor.execute(() -> {
            String raw = CryptBoxBridge.nativeSync(forceResync);
            stopService(new Intent(this, SyncForegroundService.class));
            runOnUiThread(() -> {
                busySync = false;
                try {
                    JSONObject obj = new JSONObject(raw);
                    if (obj.optBoolean("ok", false)) {
                        toast("Synced cleanly in " + obj.optLong("durationMs", 0) + " ms");
                    } else {
                        toast("Sync failed: " + obj.optString("error", "unknown"));
                    }
                } catch (Exception e) {
                    toast("Sync error: " + e.getMessage());
                }
                refreshState(true);
            });
        });
    }

    @Override
    protected void onDestroy() {
        executor.shutdown();
        syncExecutor.shutdown();
        super.onDestroy();
    }

    private void launchOpenBundle() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQ_IMPORT_BUNDLE);
    }

    private void launchSaveRecovery(String text) {
        pendingRecoveryText = text;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_TITLE, "cryptbox-recovery-kit.txt");
        startActivityForResult(intent, REQ_SAVE_RECOVERY);
    }

    private void copyText(String labelStr, String value) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(labelStr, value));
            toast("Copied to clipboard");
        }
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) return c.getString(idx);
            }
        } catch (Exception ignored) {}
        return "uploaded_" + System.currentTimeMillis();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_DEVICE_UNLOCK) {
            if (resultCode == RESULT_OK) {
                appUnlocked = true;
                refreshState(true);
                handlePairDeepLink(getIntent());
            } else {
                toast("Authentication required to unlock CryptBox.");
            }
            return;
        }
        if (requestCode == REQ_SCAN_QR && resultCode == RESULT_OK && data != null) {
            String contents = data.getStringExtra("SCAN_RESULT");
            if (contents != null) {
                String trimmed = contents.trim();
                String lower = trimmed.toLowerCase(Locale.US);
                if (trimmed.startsWith("cryptbox://pair?")) {
                    executor.execute(() -> {
                        String res = CryptBoxBridge.nativePairReceive(trimmed, "", defaultSyncDir);
                        handleSimpleResult(res, "Paired via QR code! Tap Sync Now.", () -> {
                            wizardStep = 0;
                            activeTab = 0;
                        });
                    });
                } else if (lower.startsWith("http://") || trimmed.startsWith("cryptbox://bundle?")) {
                    showHttpBundleImportDialog(trimmed);
                } else {
                    toast("QR code is not a CryptBox pairing or .cryptbox HTTP LAN link.");
                }
            } else {
                toast("QR code was empty.");
            }
            return;
        }
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        final Uri uri = data.getData();

        if (requestCode == REQ_SAVE_RECOVERY) {
            final String text = pendingRecoveryText;
            pendingRecoveryText = "";
            executor.execute(() -> {
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out != null) {
                        out.write(text.getBytes(StandardCharsets.UTF_8));
                    }
                    runOnUiThread(() -> toast("Saved Recovery Kit!"));
                } catch (Exception e) {
                    runOnUiThread(() -> toast("Save error: " + e.getMessage()));
                }
            });
            return;
        }

        if (requestCode == REQ_UPLOAD_FILE) {
            executor.execute(() -> {
                String fname = queryDisplayName(uri).replace("/", "_");
                File dest = new File(currentBrowseDir, fname);
                try (InputStream in = getContentResolver().openInputStream(uri);
                     OutputStream out = new FileOutputStream(dest)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    runOnUiThread(() -> {
                        JSONArray accs = lastState.optJSONArray("accounts");
                        if (accs != null && accs.length() > 0 && !busySync) {
                            toast("Added " + fname + " — syncing now...");
                            startSync(false);
                        } else {
                            toast("Added " + fname + " — add an account to sync.");
                            render();
                        }
                    });
                } catch (Exception e) {
                    runOnUiThread(() -> toast("Upload error: " + e.getMessage()));
                }
            });
            return;
        }

        final String pass = pendingBundlePassphrase;
        pendingBundlePassphrase = "";

        if (requestCode == REQ_EXPORT_BUNDLE) {
            executor.execute(() -> {
                File tmp = new File(getCacheDir(), "export.cryptbox");
                String raw = CryptBoxBridge.nativeExportBundle(tmp.getAbsolutePath(), pass);
                try {
                    JSONObject obj = new JSONObject(raw);
                    if (!obj.optBoolean("ok", false)) {
                        runOnUiThread(() -> toast("Export failed: " + obj.optString("error")));
                        return;
                    }
                    try (InputStream in = new FileInputStream(tmp);
                         OutputStream out = getContentResolver().openOutputStream(uri)) {
                        byte[] buf = new byte[8192];
                        int n;
                        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    }
                    tmp.delete();
                    runOnUiThread(() -> toast("Exported encrypted .cryptbox bundle!"));
                } catch (Exception e) {
                    runOnUiThread(() -> toast("Export I/O error: " + e.getMessage()));
                }
            });
        } else if (requestCode == REQ_IMPORT_BUNDLE) {
            executor.execute(() -> {
                File tmp = new File(getCacheDir(), "import.cryptbox");
                try (InputStream in = getContentResolver().openInputStream(uri);
                     OutputStream out = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                } catch (Exception e) {
                    runOnUiThread(() -> toast("Import read error: " + e.getMessage()));
                    return;
                }
                String raw = CryptBoxBridge.nativeImportBundle(tmp.getAbsolutePath(), pass, defaultSyncDir);
                tmp.delete();
                handleSimpleResult(raw, "Device paired! Tap Sync Now to pull encrypted files.", () -> {
                    wizardStep = 0;
                    activeTab = 0;
                });
            });
        }
    }

    private void handleSimpleResult(String raw, String okMsg, Runnable afterOk) {
        runOnUiThread(() -> {
            try {
                JSONObject obj = new JSONObject(raw);
                if (obj.optBoolean("ok", false)) {
                    toast(okMsg);
                    if (afterOk != null) afterOk.run();
                } else {
                    toast("Error: " + obj.optString("error", "unknown"));
                }
            } catch (Exception e) {
                toast("Error: " + e.getMessage());
            }
            refreshState(true);
        });
    }

    private Spinner makeSpinner(String[] items) {
        Spinner s = new Spinner(this);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, items);
        s.setAdapter(adapter);
        s.setMinimumHeight(dp(48));
        s.setBackground(roundRect(BG_INPUT, BORDER_CONTROL, 8, 1));
        return s;
    }

    private String plural(int n, String singular, String pluralWord) {
        return n + " " + (n == 1 ? singular : pluralWord);
    }

    private int stateColor(String key) {
        switch (key) {
            case "idle": return EMERALD;
            case "syncing": return ACCENT;
            case "paused": return AMBER;
            case "error": return RED;
            default: return TEXT_MUTED;
        }
    }

    private String friendlyState(String key) {
        switch (key) {
            case "idle": return "Up to Date";
            case "syncing": return "Syncing...";
            case "paused": return "Paused";
            case "error": return "Sync Error";
            default: return "Not Configured";
        }
    }

    private String formatBytes(long b) {
        String[] u = { "B", "KB", "MB", "GB", "TB" };
        double v = b;
        int i = 0;
        while (v >= 1024 && i + 1 < u.length) {
            v /= 1024;
            i++;
        }
        return i == 0 ? b + " B" : String.format(Locale.US, "%.2f %s", v, u[i]);
    }

    private LinearLayout makeCard() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackground(roundRect(BG_CARD, BORDER, 14, 1));
        l.setPadding(dp(18), dp(18), dp(18), dp(18));
        return l;
    }

    private LinearLayout makeMiniCard() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackground(roundRect(BG_CARD_ALT, BORDER, 12, 1));
        l.setPadding(dp(14), dp(12), dp(14), dp(12));
        return l;
    }

    private LinearLayout makeAlertCard(int color) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        int bg = Color.argb(30, Color.red(color), Color.green(color), Color.blue(color));
        int st = Color.argb(115, Color.red(color), Color.green(color), Color.blue(color));
        l.setBackground(roundRect(bg, st, 12, 1));
        l.setPadding(dp(16), dp(14), dp(16), dp(14));
        return l;
    }

    private TextView makePill(String text, int color) {
        TextView tv = label(text, 11, color, true);
        int bg = Color.argb(32, Color.red(color), Color.green(color), Color.blue(color));
        int stroke = Color.argb(110, Color.red(color), Color.green(color), Color.blue(color));
        tv.setBackground(roundRect(bg, stroke, 100, 1));
        tv.setPadding(dp(10), dp(4), dp(10), dp(4));
        return tv;
    }

    private Button makePrimaryButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(ACCENT_FG);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setTypeface(null, Typeface.BOLD);
        b.setMinHeight(dp(48));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setStateListAnimator(null);
        b.setBackground(roundRect(ACCENT, 0, 10, 0));
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        return b;
    }

    private Button makeSecondaryButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(TEXT_PRIMARY);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setMinHeight(dp(48));
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setStateListAnimator(null);
        b.setBackground(roundRect(BG_BTN_SEC, BORDER_CONTROL, 10, 1));
        b.setPadding(dp(14), dp(12), dp(14), dp(12));
        return b;
    }

    private EditText makeInput(String hint, boolean password) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(TEXT_MUTED);
        et.setTextColor(TEXT_PRIMARY);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        et.setMinHeight(dp(48));
        et.setSingleLine(!hint.contains("per line"));
        if (password) {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        }
        et.setBackground(roundRect(BG_INPUT, BORDER_CONTROL, 10, 1));
        et.setPadding(dp(14), dp(12), dp(14), dp(12));
        return et;
    }

    private View makeBar(float fraction, int color, int heightDp) {
        LinearLayout track = new LinearLayout(this);
        track.setBackground(roundRect(BG_INPUT, BORDER, heightDp, 1));
        float f = Math.max(0.01f, Math.min(1f, fraction));
        View fill = new View(this);
        fill.setBackground(roundRect(color, 0, heightDp, 0));
        track.addView(fill, new LinearLayout.LayoutParams(0, dp(heightDp), f));
        track.addView(new View(this), new LinearLayout.LayoutParams(0, dp(heightDp), 1f - f));
        return track;
    }

    private GradientDrawable roundRect(int fill, int stroke, int radiusDp, int strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0 && stroke != 0) {
            d.setStroke(dp(strokeDp), stroke);
        }
        return d;
    }

    private TextView label(String text, float sp, int color, boolean bold) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(null, Typeface.BOLD);
        return tv;
    }

    private View divider() {
        View v = new View(this);
        v.setBackgroundColor(BORDER);
        v.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 1));
        return v;
    }

    private View space(int dpVal) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(dpVal)));
        return v;
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams cardParams() {
        LinearLayout.LayoutParams lp = matchWrap();
        lp.bottomMargin = dp(16);
        return lp;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
    }
}
