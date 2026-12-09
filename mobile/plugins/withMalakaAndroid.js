const fs = require('fs');
const path = require('path');
const {
  withAndroidManifest,
  withAppBuildGradle,
  withDangerousMod,
  withGradleProperties,
  withMainActivity,
} = require('@expo/config-plugins');

const RELEASE_MANIFEST = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools">
    <!-- Strip INTERNET permission in release builds: Malaka is strictly offline. -->
    <uses-permission android:name="android.permission.INTERNET" tools:node="remove" />
    <!-- Strip SYSTEM_ALERT_WINDOW in release builds (debug dev-client overlay only). -->
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" tools:node="remove" />
    <!-- Scope legacy storage permissions strictly to Android 9 (API 28) and below. -->
    <uses-permission
        android:name="android.permission.READ_EXTERNAL_STORAGE"
        android:maxSdkVersion="28"
        tools:replace="android:maxSdkVersion" />
    <uses-permission
        android:name="android.permission.WRITE_EXTERNAL_STORAGE"
        android:maxSdkVersion="28"
        tools:replace="android:maxSdkVersion" />
</manifest>
`;

const PROGUARD_MALAKA_RULES = `
# --- Malaka UniFFI + JNA keep rules (prevent R8 stripping native JNI/JNA callbacks) ---
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.malaka_ffi.** { *; }
-keep class dev.malaka.nativebridge.** { *; }
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
`;

const FILE_PROVIDER_PATHS = `<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <cache-path name="malaka_share" path="malaka-share/" />
    <external-path name="malaka_downloads" path="Download/Malaka/" />
</paths>
`;

/**
 * Adds ACTION_VIEW (.mlk) and ACTION_SEND intent filters to MainActivity,
 * plus registers a FileProvider for sharing encrypted/decrypted outputs.
 */
function withMalakaManifest(config) {
  return withAndroidManifest(config, (modConfig) => {
    const manifest = modConfig.modResults;
    const root = manifest.manifest;

    if (!root.$) {
      root.$ = {};
    }
    if (!root.$['xmlns:tools']) {
      root.$['xmlns:tools'] = 'http://schemas.android.com/tools';
    }

    const application = root.application?.[0];
    if (!application) {
      return modConfig;
    }

    // 1. Add FileProvider for Share / Export
    if (!application.provider) {
      application.provider = [];
    }
    const providerAuthority = '${applicationId}.fileprovider';
    const hasProvider = application.provider.some(
      (p) => p.$?.['android:authorities'] === providerAuthority
    );
    if (!hasProvider) {
      application.provider.push({
        $: {
          'android:name': 'androidx.core.content.FileProvider',
          'android:authorities': providerAuthority,
          'android:exported': 'false',
          'android:grantUriPermissions': 'true',
        },
        'meta-data': [
          {
            $: {
              'android:name': 'android.support.FILE_PROVIDER_PATHS',
              'android:resource': '@xml/malaka_file_paths',
            },
          },
        ],
      });
    }

    // 2. Add ACTION_VIEW (.mlk) and ACTION_SEND intent filters to MainActivity
    const mainActivity = application.activity?.find(
      (activity) =>
        activity.$?.['android:name'] === '.MainActivity' ||
        activity.$?.['android:name']?.endsWith('.MainActivity')
    );

    if (mainActivity) {
      if (!mainActivity['intent-filter']) {
        mainActivity['intent-filter'] = [];
      }

      const hasActionViewMlk = mainActivity['intent-filter'].some((filter) =>
        filter.action?.some((a) => a.$?.['android:name'] === 'android.intent.action.VIEW') &&
        filter.data?.some((d) => d.$?.['android:pathPattern'] === '.*\\.mlk')
      );

      if (!hasActionViewMlk) {
        mainActivity['intent-filter'].push({
          action: [{ $: { 'android:name': 'android.intent.action.VIEW' } }],
          category: [
            { $: { 'android:name': 'android.intent.category.DEFAULT' } },
            { $: { 'android:name': 'android.intent.category.BROWSABLE' } },
          ],
          data: [
            {
              $: {
                'android:scheme': 'content',
                'android:host': '*',
                'android:mimeType': '*/*',
                'android:pathPattern': '.*\\.mlk',
              },
            },
            {
              $: {
                'android:scheme': 'file',
                'android:host': '*',
                'android:mimeType': '*/*',
                'android:pathPattern': '.*\\.mlk',
              },
            },
            {
              $: {
                'android:scheme': 'content',
                'android:mimeType': 'application/octet-stream',
              },
            },
            {
              $: {
                'android:scheme': 'content',
                'android:mimeType': 'application/vnd.malaka.encrypted',
              },
            },
          ],
        });
      }

      const hasActionSend = mainActivity['intent-filter'].some((filter) =>
        filter.action?.some((a) => a.$?.['android:name'] === 'android.intent.action.SEND')
      );

      if (!hasActionSend) {
        mainActivity['intent-filter'].push({
          action: [{ $: { 'android:name': 'android.intent.action.SEND' } }],
          category: [{ $: { 'android:name': 'android.intent.category.DEFAULT' } }],
          data: [{ $: { 'android:mimeType': '*/*' } }],
        });
      }
    }

    return modConfig;
  });
}

/**
 * Enables WindowManager.LayoutParams.FLAG_SECURE in MainActivity so screenshots,
 * screen recordings, and app-switcher previews cannot capture passphrases or filenames.
 */
function withFlagSecureMainActivity(config) {
  return withMainActivity(config, (modConfig) => {
    let contents = modConfig.modResults.contents;

    if (!contents.includes('import android.view.WindowManager')) {
      contents = contents.replace(
        'import android.os.Bundle',
        'import android.os.Bundle\nimport android.view.WindowManager'
      );
    }

    const flagSecureLine =
      '    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)';

    if (!contents.includes('WindowManager.LayoutParams.FLAG_SECURE')) {
      if (contents.includes('super.onCreate(null)')) {
        contents = contents.replace(
          'super.onCreate(null)',
          `super.onCreate(null)\n${flagSecureLine}`
        );
      } else if (contents.includes('super.onCreate(savedInstanceState)')) {
        contents = contents.replace(
          'super.onCreate(savedInstanceState)',
          `super.onCreate(savedInstanceState)\n${flagSecureLine}`
        );
      }
    }

    modConfig.modResults.contents = contents;
    return modConfig;
  });
}

/**
 * Adds JNA Android AAR (required by UniFFI Kotlin bindings) and 16 KB page-size
 * compatible JNI packaging settings to app/build.gradle.
 */
function withJnaAndPackagingGradle(config) {
  return withAppBuildGradle(config, (modConfig) => {
    let contents = modConfig.modResults.contents;

    const jnaDep = 'implementation("net.java.dev.jna:jna:5.14.0@aar")';
    if (!contents.includes('net.java.dev.jna:jna')) {
      contents = contents.replace(
        /dependencies\s*\{/,
        `dependencies {\n    ${jnaDep}`
      );
    }

    if (!contents.includes('useLegacyPackaging = false')) {
      if (contents.includes('packagingOptions {')) {
        contents = contents.replace(
          'packagingOptions {',
          'packagingOptions {\n        jniLibs {\n            useLegacyPackaging = false\n        }'
        );
      } else if (contents.includes('android {')) {
        contents = contents.replace(
          'android {',
          'android {\n    packaging {\n        jniLibs {\n            useLegacyPackaging = false\n        }\n    }'
        );
      }
    }

    // Per-ABI splits + universal APK so modern arm64-v8a phones get a slim ~22-28 MB APK.
    if (!contents.includes('splits {')) {
      contents = contents.replace(
        'android {',
        `android {
    splits {
        abi {
            enable true
            reset()
            include "arm64-v8a", "armeabi-v7a", "x86_64"
            universalApk true
        }
    }`
      );
    }

    modConfig.modResults.contents = contents;
    return modConfig;
  });
}

/**
 * Tunes gradle.properties for lean release APKs: R8 minification & resource shrinking,
 * drop unused 32-bit x86 architecture, and disable unused GIF/WebP native decoders.
 */
function withLeanGradleProperties(config) {
  return withGradleProperties(config, (modConfig) => {
    const overrides = {
      reactNativeArchitectures: 'armeabi-v7a,arm64-v8a,x86_64',
      'android.enableProguardInReleaseBuilds': 'true',
      'android.enableShrinkResourcesInReleaseBuilds': 'true',
      'expo.gif.enabled': 'false',
      'expo.webp.enabled': 'false',
      'expo.webp.animated': 'false',
    };

    for (const [key, value] of Object.entries(overrides)) {
      const existing = modConfig.modResults.find(
        (item) => item.type === 'property' && item.key === key
      );
      if (existing) {
        existing.value = value;
      } else {
        modConfig.modResults.push({ type: 'property', key, value });
      }
    }

    return modConfig;
  });
}

/**
 * Writes release-only AndroidManifest.xml (removing INTERNET permission) and
 * FileProvider XML resource paths.
 */
function withMalakaAndroidFiles(config) {
  return withDangerousMod(config, [
    'android',
    async (modConfig) => {
      const platformRoot = modConfig.modRequest.platformProjectRoot;

      const releaseDir = path.join(platformRoot, 'app', 'src', 'release');
      fs.mkdirSync(releaseDir, { recursive: true });
      fs.writeFileSync(path.join(releaseDir, 'AndroidManifest.xml'), RELEASE_MANIFEST, 'utf8');

      const xmlDir = path.join(platformRoot, 'app', 'src', 'main', 'res', 'xml');
      fs.mkdirSync(xmlDir, { recursive: true });
      fs.writeFileSync(path.join(xmlDir, 'malaka_file_paths.xml'), FILE_PROVIDER_PATHS, 'utf8');

      const proguardPath = path.join(platformRoot, 'app', 'proguard-rules.pro');
      if (fs.existsSync(proguardPath)) {
        const existing = fs.readFileSync(proguardPath, 'utf8');
        if (!existing.includes('uniffi.malaka_ffi')) {
          fs.appendFileSync(proguardPath, PROGUARD_MALAKA_RULES, 'utf8');
        }
      } else {
        fs.writeFileSync(proguardPath, PROGUARD_MALAKA_RULES, 'utf8');
      }

      return modConfig;
    },
  ]);
}

function withMalakaAndroid(config) {
  config = withMalakaManifest(config);
  config = withFlagSecureMainActivity(config);
  config = withJnaAndPackagingGradle(config);
  config = withLeanGradleProperties(config);
  config = withMalakaAndroidFiles(config);
  return config;
}

module.exports = withMalakaAndroid;
