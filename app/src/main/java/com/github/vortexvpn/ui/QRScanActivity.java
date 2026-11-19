package com.github.vortexvpn.ui;

import android.Manifest;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.ImageFormat;
import android.os.Bundle;
import android.util.Log;
import android.view.MenuItem;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.common.util.concurrent.ListenableFuture;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.ChecksumException;
import com.google.zxing.DecodeHintType;
import com.google.zxing.FormatException;
import com.google.zxing.NotFoundException;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.multi.qrcode.QRCodeMultiReader;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

import com.github.vortexvpn.R;
import com.github.vortexvpn.service.SubscriptionWork;

public class QRScanActivity extends AppCompatActivity {

    private final String TAG = "QRScanActivity";
    private final AtomicBoolean scanHandled = new AtomicBoolean(false);
    private PreviewView previewView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Log.d(TAG, "onCreate");

        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_qrscan);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        // title

        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
            getSupportActionBar().setTitle(R.string.qrcode_scan);
        }

        previewView = findViewById(R.id.preview_view);

        // request camera permission

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(this, new String[]{Manifest.permission.CAMERA}, 2);
        } else {
            // start camera
            startCamera();
        }

    }


    @Override
    public void onRequestPermissionsResult(int requestCode, @NonNull String[] permissions, @NonNull int[] grantResults, int deviceId) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults, deviceId);

        // camera permission
        if (requestCode == 2) {
            if (grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                startCamera();
            } else {
                Toast.makeText(this, R.string.no_camera_permission, Toast.LENGTH_SHORT).show();
                finish();
            }
        }
    }

    void startCamera() {
        ListenableFuture<ProcessCameraProvider> cameraProviderFuture = ProcessCameraProvider.getInstance(this);
        cameraProviderFuture.addListener(() -> {
            try {
                ProcessCameraProvider cameraProvider = cameraProviderFuture.get();
                bindPreview(cameraProvider);
            } catch (ExecutionException | InterruptedException e) {
                Log.wtf(TAG, "process camera provider", e);
            }
        }, ContextCompat.getMainExecutor(this));
    }

    void bindPreview(@NonNull ProcessCameraProvider cameraProvider) {
        // preview

        Preview preview = new Preview.Builder().build();
        previewView.setScaleType(PreviewView.ScaleType.FILL_CENTER);
        previewView.setImplementationMode(PreviewView.ImplementationMode.PERFORMANCE);
        preview.setSurfaceProvider(previewView.getSurfaceProvider());


        ImageAnalysis imageAnalysis = new ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build();

        Map<DecodeHintType, Object> decodeHints = new EnumMap<>(DecodeHintType.class);
        decodeHints.put(DecodeHintType.CHARACTER_SET, StandardCharsets.UTF_8.name());
        decodeHints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        QRCodeMultiReader multiReader = new QRCodeMultiReader();

        imageAnalysis.setAnalyzer(getMainExecutor(), imageProxy -> {
            try {
                if (scanHandled.get()
                        || (imageProxy.getFormat() != ImageFormat.YUV_420_888
                        && imageProxy.getFormat() != ImageFormat.YUV_422_888
                        && imageProxy.getFormat() != ImageFormat.YUV_444_888)) {
                    return;
                }

                ByteBuffer byteBuffer = imageProxy.getPlanes()[0].getBuffer();
                byte[] imageData = new byte[byteBuffer.capacity()];
                byteBuffer.get(imageData);

                PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                        imageData,
                        imageProxy.getWidth(), imageProxy.getHeight(),
                        0, 0,
                        imageProxy.getWidth(), imageProxy.getHeight(),
                        false
                );

                try {
                    Result result;
                    try {
                        result = multiReader.decode(new BinaryBitmap(new HybridBinarizer(source)), decodeHints);
                    } catch (FormatException | ChecksumException | NotFoundException firstErr) {
                        result = multiReader.decode(new BinaryBitmap(new GlobalHistogramBinarizer(source)), decodeHints);
                    }
                    String text = result.getText();
                    if (text == null || !scanHandled.compareAndSet(false, true)) {
                        return;
                    }

                    Log.i(TAG, "decode: " + text);

                    cameraProvider.unbind(preview);
                    cameraProvider.unbind(imageAnalysis);

                    ShareUiHelper.inspectAndShowTextImport(
                            QRScanActivity.this,
                            text,
                            QRScanActivity.this::finish,
                            QRScanActivity.this::finish
                    );
                } catch (FormatException | ChecksumException | NotFoundException e) {
                    // ignored
                }
            } finally {
                imageProxy.close();
            }
        });

        // bind to camera provider

        CameraSelector cameraSelector = new CameraSelector.Builder()
                .requireLensFacing(CameraSelector.LENS_FACING_BACK)
                .build();

        cameraProvider.bindToLifecycle(this, cameraSelector, imageAnalysis, preview);

    }


    @Override
    protected void onDestroy() {
        super.onDestroy();
        Log.d(TAG, "onDestroy");
    }


    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
