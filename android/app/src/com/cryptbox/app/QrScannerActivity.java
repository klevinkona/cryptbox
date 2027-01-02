package com.cryptbox.app;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.Insets;
import android.graphics.Matrix;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Built-in Camera2 + Rust rqrr QR scanner for CryptBox LAN pairing and HTTP LAN .cryptbox import.
 */
public class QrScannerActivity extends Activity {
    private static final int REQ_CAMERA = 3001;
    private static final int BG_CANVAS = Color.parseColor("#0D1119");
    private static final int BG_SIDEBAR = Color.parseColor("#10151F");
    private static final int BG_CARD = Color.parseColor("#161D29");
    private static final int BORDER = Color.parseColor("#263144");
    private static final int ACCENT = Color.parseColor("#0EA5E9");
    private static final int TEXT_PRIMARY = Color.parseColor("#F1F5F9");
    private static final int TEXT_MUTED = Color.parseColor("#94A3B8");

    private TextureView textureView;
    private LinearLayout topBar;
    private LinearLayout bottomBar;
    private Button flashBtn;

    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private CaptureRequest.Builder previewRequestBuilder;
    private ImageReader imageReader;
    private HandlerThread bgThread;
    private Handler bgHandler;
    private String cameraId;
    private Size previewSize = new Size(1280, 720);
    private int sensorOrientation = 90;
    private boolean flashAvailable = false;
    private boolean torchOn = false;

    private final AtomicBoolean decoding = new AtomicBoolean(false);
    private final AtomicBoolean found = new AtomicBoolean(false);
    private long lastDecodeMs = 0L;
    private byte[] reuseYPlane = null;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(BG_CANVAS);

        textureView = new TextureView(this);
        root.addView(textureView, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // Subtle dark overlay with centered Sky Accent reticle
        FrameLayout overlay = new FrameLayout(this);
        View reticle = new View(this);
        GradientDrawable rd = new GradientDrawable();
        rd.setColor(Color.TRANSPARENT);
        rd.setCornerRadius(dp(18));
        rd.setStroke(dp(3), ACCENT);
        reticle.setBackground(rd);
        FrameLayout.LayoutParams rlp = new FrameLayout.LayoutParams(dp(240), dp(240));
        rlp.gravity = Gravity.CENTER;
        overlay.addView(reticle, rlp);
        root.addView(overlay, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT
        ));

        // Top bar
        topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(Color.argb(210, 16, 21, 31));
        topBar.setPadding(dp(16), dp(14), dp(16), dp(14));

        TextView title = new TextView(this);
        title.setText("Scan CryptBox QR");
        title.setTextSize(18);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(TEXT_PRIMARY);
        topBar.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        flashBtn = makeBarButton("Flash");
        flashBtn.setVisibility(View.GONE);
        flashBtn.setOnClickListener(v -> toggleTorch());
        LinearLayout.LayoutParams flp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        );
        flp.rightMargin = dp(8);
        topBar.addView(flashBtn, flp);

        Button closeBtn = makeBarButton("Close");
        closeBtn.setOnClickListener(v -> {
            setResult(RESULT_CANCELED);
            finish();
        });
        topBar.addView(closeBtn);

        FrameLayout.LayoutParams topLp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        );
        topLp.gravity = Gravity.TOP;
        root.addView(topBar, topLp);

        // Bottom hint bar
        bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.VERTICAL);
        bottomBar.setGravity(Gravity.CENTER);
        bottomBar.setBackgroundColor(Color.argb(220, 16, 21, 31));
        bottomBar.setPadding(dp(18), dp(14), dp(18), dp(18));

        TextView hint = new TextView(this);
        hint.setText("Point camera at Desktop LAN Pairing QR or HTTP .cryptbox QR");
        hint.setTextSize(13);
        hint.setTextColor(TEXT_MUTED);
        hint.setGravity(Gravity.CENTER);
        bottomBar.addView(hint);

        FrameLayout.LayoutParams botLp = new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        );
        botLp.gravity = Gravity.BOTTOM;
        root.addView(bottomBar, botLp);

        root.setOnApplyWindowInsetsListener((v, insets) -> {
            int l = 0, t = 0, r = 0, b = 0;
            if (Build.VERSION.SDK_INT >= 30) {
                Insets sys = insets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()
                );
                l = sys.left;
                t = sys.top;
                r = sys.right;
                b = sys.bottom;
            } else {
                l = insets.getSystemWindowInsetLeft();
                t = insets.getSystemWindowInsetTop();
                r = insets.getSystemWindowInsetRight();
                b = insets.getSystemWindowInsetBottom();
            }
            topBar.setPadding(dp(16) + l, dp(14) + t, dp(16) + r, dp(14));
            bottomBar.setPadding(dp(18) + l, dp(14), dp(18) + r, dp(18) + b);
            return insets;
        });

        setContentView(root);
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
        root.requestApplyInsets();
    }

    private Button makeBarButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(13);
        b.setTextColor(TEXT_PRIMARY);
        b.setStateListAnimator(null);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setMinHeight(dp(36));
        b.setMinimumHeight(dp(36));
        b.setPadding(dp(14), dp(6), dp(14), dp(6));
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(BG_CARD);
        gd.setCornerRadius(dp(10));
        gd.setStroke(dp(1), BORDER);
        b.setBackground(gd);
        return b;
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] { Manifest.permission.CAMERA }, REQ_CAMERA);
            return;
        }
        startCameraPipeline();
    }

    @Override
    protected void onPause() {
        stopCameraPipeline();
        super.onPause();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startCameraPipeline();
            } else {
                Toast.makeText(this, "Camera permission required to scan QR codes", Toast.LENGTH_SHORT).show();
                setResult(RESULT_CANCELED);
                finish();
            }
        }
    }

    private void startCameraPipeline() {
        if (bgThread == null) {
            bgThread = new HandlerThread("CryptBoxQrCamera");
            bgThread.start();
            bgHandler = new Handler(bgThread.getLooper());
        }
        if (textureView.isAvailable()) {
            openCamera(textureView.getWidth(), textureView.getHeight());
        } else {
            textureView.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
                @Override
                public void onSurfaceTextureAvailable(SurfaceTexture surface, int width, int height) {
                    openCamera(width, height);
                }

                @Override
                public void onSurfaceTextureSizeChanged(SurfaceTexture surface, int width, int height) {
                    configureTransform(width, height);
                }

                @Override
                public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) {
                    return true;
                }

                @Override
                public void onSurfaceTextureUpdated(SurfaceTexture surface) {}
            });
        }
    }

    private void stopCameraPipeline() {
        try {
            if (captureSession != null) {
                captureSession.close();
                captureSession = null;
            }
            if (cameraDevice != null) {
                cameraDevice.close();
                cameraDevice = null;
            }
            if (imageReader != null) {
                imageReader.close();
                imageReader = null;
            }
        } catch (Exception ignored) {}
        if (bgThread != null) {
            bgThread.quitSafely();
            try {
                bgThread.join(500);
            } catch (InterruptedException ignored) {}
            bgThread = null;
            bgHandler = null;
        }
    }

    private void openCamera(int viewWidth, int viewHeight) {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        CameraManager mgr = (CameraManager) getSystemService(CAMERA_SERVICE);
        if (mgr == null) {
            finishWithError("Camera service unavailable");
            return;
        }
        try {
            String chosenId = null;
            for (String id : mgr.getCameraIdList()) {
                CameraCharacteristics cc = mgr.getCameraCharacteristics(id);
                Integer facing = cc.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    chosenId = id;
                    break;
                }
                if (chosenId == null) chosenId = id;
            }
            if (chosenId == null) {
                finishWithError("No camera found on device");
                return;
            }
            cameraId = chosenId;
            CameraCharacteristics cc = mgr.getCameraCharacteristics(cameraId);
            Integer so = cc.get(CameraCharacteristics.SENSOR_ORIENTATION);
            sensorOrientation = (so != null) ? so : 90;
            Boolean flash = cc.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
            flashAvailable = (flash != null && flash);
            runOnUiThread(() -> flashBtn.setVisibility(flashAvailable ? View.VISIBLE : View.GONE));

            StreamConfigurationMap map = cc.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map != null) {
                previewSize = pickBestSize(
                    map.getOutputSizes(SurfaceTexture.class),
                    map.getOutputSizes(ImageFormat.YUV_420_888)
                );
            }

            configureTransform(viewWidth, viewHeight);
            imageReader = ImageReader.newInstance(
                previewSize.getWidth(),
                previewSize.getHeight(),
                ImageFormat.YUV_420_888,
                2
            );
            imageReader.setOnImageAvailableListener(reader -> {
                Image img = reader.acquireLatestImage();
                if (img == null) return;
                try {
                    processImage(img);
                } finally {
                    img.close();
                }
            }, bgHandler);

            mgr.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    cameraDevice = camera;
                    createCameraSession();
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    camera.close();
                    cameraDevice = null;
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    camera.close();
                    cameraDevice = null;
                    finishWithError("Camera open error (" + error + ")");
                }
            }, bgHandler);
        } catch (CameraAccessException | SecurityException e) {
            finishWithError("Camera error: " + e.getMessage());
        }
    }

    private Size pickBestSize(Size[] previewSizes, Size[] yuvSizes) {
        if (previewSizes == null || previewSizes.length == 0) {
            return new Size(1280, 720);
        }
        Size best = previewSizes[0];
        int bestDiff = Integer.MAX_VALUE;
        for (Size s : previewSizes) {
            if (s.getWidth() > 1280 || s.getHeight() > 1080) continue;
            boolean yuvOk = (yuvSizes == null);
            if (yuvSizes != null) {
                for (Size ys : yuvSizes) {
                    if (ys.getWidth() == s.getWidth() && ys.getHeight() == s.getHeight()) {
                        yuvOk = true;
                        break;
                    }
                }
            }
            if (!yuvOk) continue;
            int diff = Math.abs(s.getWidth() - 960) + Math.abs(s.getHeight() - 720);
            if (diff < bestDiff) {
                bestDiff = diff;
                best = s;
            }
        }
        return best;
    }

    private void createCameraSession() {
        try {
            SurfaceTexture st = textureView.getSurfaceTexture();
            if (st == null || cameraDevice == null || imageReader == null) return;
            st.setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
            Surface previewSurface = new Surface(st);
            Surface readerSurface = imageReader.getSurface();

            previewRequestBuilder = cameraDevice.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            previewRequestBuilder.addTarget(previewSurface);
            previewRequestBuilder.addTarget(readerSurface);
            previewRequestBuilder.set(
                CaptureRequest.CONTROL_AF_MODE,
                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE
            );

            cameraDevice.createCaptureSession(
                Arrays.asList(previewSurface, readerSurface),
                new CameraCaptureSession.StateCallback() {
                    @Override
                    public void onConfigured(CameraCaptureSession session) {
                        if (cameraDevice == null) return;
                        captureSession = session;
                        try {
                            session.setRepeatingRequest(previewRequestBuilder.build(), null, bgHandler);
                        } catch (CameraAccessException ignored) {}
                    }

                    @Override
                    public void onConfigureFailed(CameraCaptureSession session) {
                        finishWithError("Failed to configure camera preview");
                    }
                },
                bgHandler
            );
        } catch (CameraAccessException e) {
            finishWithError("Camera session error: " + e.getMessage());
        }
    }

    private void toggleTorch() {
        if (!flashAvailable || captureSession == null || previewRequestBuilder == null) return;
        torchOn = !torchOn;
        previewRequestBuilder.set(
            CaptureRequest.FLASH_MODE,
            torchOn ? CaptureRequest.FLASH_MODE_TORCH : CaptureRequest.FLASH_MODE_OFF
        );
        try {
            captureSession.setRepeatingRequest(previewRequestBuilder.build(), null, bgHandler);
            flashBtn.setText(torchOn ? "Flash On" : "Flash");
        } catch (CameraAccessException ignored) {}
    }

    private void configureTransform(int viewWidth, int viewHeight) {
        if (textureView == null || viewWidth <= 0 || viewHeight <= 0) return;
        int rotation = getWindowManager().getDefaultDisplay().getRotation();
        Matrix matrix = new Matrix();
        RectF viewRect = new RectF(0, 0, viewWidth, viewHeight);
        float centerX = viewRect.centerX();
        float centerY = viewRect.centerY();

        float bufW = previewSize.getHeight();
        float bufH = previewSize.getWidth();
        if (sensorOrientation == 0 || sensorOrientation == 180) {
            bufW = previewSize.getWidth();
            bufH = previewSize.getHeight();
        }
        float scale = Math.max(viewWidth / bufW, viewHeight / bufH);
        matrix.setScale((bufW * scale) / viewWidth, (bufH * scale) / viewHeight, centerX, centerY);

        if (Surface.ROTATION_90 == rotation || Surface.ROTATION_270 == rotation) {
            matrix.postRotate(90 * (rotation - 2), centerX, centerY);
        } else if (Surface.ROTATION_180 == rotation) {
            matrix.postRotate(180, centerX, centerY);
        }
        runOnUiThread(() -> textureView.setTransform(matrix));
    }

    private void processImage(Image image) {
        if (found.get()) return;
        long now = System.currentTimeMillis();
        if (now - lastDecodeMs < 150L) return;
        if (!decoding.compareAndSet(false, true)) return;
        lastDecodeMs = now;

        try {
            Image.Plane yPlane = image.getPlanes()[0];
            ByteBuffer buf = yPlane.getBuffer();
            int len = buf.remaining();
            if (reuseYPlane == null || reuseYPlane.length != len) {
                reuseYPlane = new byte[len];
            }
            buf.get(reuseYPlane);

            String raw = CryptBoxBridge.nativeDecodeQrGrayscale(
                reuseYPlane,
                image.getWidth(),
                image.getHeight(),
                yPlane.getRowStride(),
                yPlane.getPixelStride()
            );
            JSONObject obj = new JSONObject(raw);
            if (obj.optBoolean("found", false)) {
                String text = obj.optString("text", "").trim();
                if (!text.isEmpty() && found.compareAndSet(false, true)) {
                    runOnUiThread(() -> {
                        Intent res = new Intent();
                        res.putExtra("SCAN_RESULT", text);
                        setResult(RESULT_OK, res);
                        finish();
                    });
                }
            }
        } catch (Exception ignored) {
        } finally {
            decoding.set(false);
        }
    }

    private void finishWithError(String msg) {
        runOnUiThread(() -> {
            Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
            setResult(RESULT_CANCELED);
            finish();
        });
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
