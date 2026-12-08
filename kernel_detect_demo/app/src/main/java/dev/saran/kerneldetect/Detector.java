package dev.saran.kerneldetect;

final class Detector {
    static {
        System.loadLibrary("kerneldetect");
    }

    private Detector() {
    }

    static native String nativeScan(
            String filesDir,
            int sdkInt,
            String manufacturer,
            String model,
            String device,
            String androidRelease,
            String fingerprint,
            String tags,
            String securityPatch);

    static native String nativeEngineVersion();
}
