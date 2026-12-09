package dev.malaka.nativebridge

import android.app.Activity
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.provider.MediaStore
import android.provider.OpenableColumns
import androidx.core.content.FileProvider
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import uniffi.malaka_ffi.FfiAuthMode
import uniffi.malaka_ffi.FfiException
import uniffi.malaka_ffi.FfiOperation
import uniffi.malaka_ffi.FfiOperationStage
import uniffi.malaka_ffi.FfiProgressListener
import uniffi.malaka_ffi.FfiProgressUpdate
import uniffi.malaka_ffi.evaluatePassphraseStrength
import uniffi.malaka_ffi.inspectHeaderBytes
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

private const val REQUEST_PICK_FILE = 41001
private const val REQUEST_SAVE_SAF = 41002
private const val MAX_FILE_SIZE_BYTES = 1_073_741_824L // 1 GiB
private const val STORAGE_HEADROOM_BYTES = 16L * 1024L * 1024L // 16 MiB
private const val HEADER_INSPECT_BYTES = 56
private const val WORK_DIR_NAME = "malaka-work"
private const val DOWNLOADS_SUBDIR = "Malaka"

class MalakaNativeModule : Module() {
  private val ioScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
  private val activeOperation = AtomicReference<FfiOperation?>(null)
  private val copyCancelled = AtomicBoolean(false)

  private var pendingPickPromise: Promise? = null
  private var pendingSafPromise: Promise? = null
  private var pendingSafSourceUri: Uri? = null
  private var initialIntentConsumed = false

  override fun definition() = ModuleDefinition {
    Name("MalakaNative")

    Events("onProgress", "onIncomingFile")

    OnCreate {
      wipeStaleWorkDir()
    }

    OnDestroy {
      activeOperation.getAndSet(null)?.cancel()
      ioScope.cancel()
      wipeStaleWorkDir()
    }

    OnNewIntent { intent ->
      val uri = extractSharedUri(intent) ?: return@OnNewIntent
      val context = appContext.reactContext ?: return@OnNewIntent
      val metadata = resolveFileMetadata(context, uri)
      sendEvent("onIncomingFile", metadata)
    }

    OnActivityResult { _, payload ->
      when (payload.requestCode) {
        REQUEST_PICK_FILE -> handlePickFileResult(payload.resultCode, payload.data)
        REQUEST_SAVE_SAF -> handleSaveSafResult(payload.resultCode, payload.data)
      }
    }

    AsyncFunction("pickFile") { promise: Promise ->
      val activity = appContext.currentActivity
      if (activity == null) {
        promise.reject("NO_ACTIVITY", "No active Android activity available to open file picker.", null)
        return@AsyncFunction
      }
      if (pendingPickPromise != null) {
        promise.reject("PICKER_BUSY", "A file picker dialog is already open.", null)
        return@AsyncFunction
      }
      pendingPickPromise = promise
      val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        // Always use */* so .mlk files with arbitrary or unknown MIME types are selectable.
        type = "*/*"
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
      }
      try {
        activity.startActivityForResult(intent, REQUEST_PICK_FILE)
      } catch (e: Exception) {
        pendingPickPromise = null
        promise.reject("PICKER_ERROR", e.message ?: "Failed to launch system file picker.", e)
      }
    }

    AsyncFunction("getInitialSharedUri") { promise: Promise ->
      val activity = appContext.currentActivity
      val context = appContext.reactContext
      if (activity == null || context == null || initialIntentConsumed) {
        promise.resolve(null)
        return@AsyncFunction
      }
      val uri = extractSharedUri(activity.intent)
      if (uri == null) {
        promise.resolve(null)
        return@AsyncFunction
      }
      initialIntentConsumed = true
      promise.resolve(resolveFileMetadata(context, uri))
    }

    AsyncFunction("inspectUri") { uriString: String, promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("NO_CONTEXT", "Android context is not available.", null)
        return@AsyncFunction
      }
      ioScope.launch {
        try {
          val uri = Uri.parse(uriString)
          val headerBytes = readPrefixBytes(context, uri, HEADER_INSPECT_BYTES)
          if (headerBytes.isEmpty()) {
            promise.resolve(nonMlkInspectResult())
            return@launch
          }
          try {
            val info = inspectHeaderBytes(headerBytes)
            val keyType = when (info.authMode) {
              FfiAuthMode.PASSPHRASE -> "Passphrase"
              FfiAuthMode.PIN -> "Pin"
              FfiAuthMode.FIDO2 -> "Fido2Usb"
            }
            val (isSupported, unsupportedReason) = when (info.authMode) {
              FfiAuthMode.PIN -> false to
                "This .mlk file is protected with a PIN key, which is not yet supported on Malaka Mobile."
              FfiAuthMode.FIDO2 -> false to
                "This .mlk file is protected with a FIDO2 USB key, which is not yet supported on Malaka Mobile."
              FfiAuthMode.PASSPHRASE -> true to null
            }
            promise.resolve(
              mapOf(
                "isMlk" to true,
                "formatVersion" to info.version.toInt(),
                "keyType" to keyType,
                "payloadKind" to null,
                "isSupported" to isSupported,
                "unsupportedReason" to unsupportedReason
              )
            )
          } catch (_: FfiException.InvalidMagic) {
            promise.resolve(nonMlkInspectResult())
          } catch (e: FfiException.UnsupportedVersion) {
            promise.resolve(
              mapOf(
                "isMlk" to true,
                "formatVersion" to e.version.toInt(),
                "keyType" to null,
                "payloadKind" to null,
                "isSupported" to false,
                "unsupportedReason" to e.reason
              )
            )
          } catch (e: FfiException.UnsupportedAuthMode) {
            promise.resolve(
              mapOf(
                "isMlk" to true,
                "formatVersion" to null,
                "keyType" to null,
                "payloadKind" to null,
                "isSupported" to false,
                "unsupportedReason" to e.reason
              )
            )
          } catch (_: FfiException) {
            promise.resolve(nonMlkInspectResult())
          }
        } catch (e: Exception) {
          promise.reject("INSPECT_FAILED", e.message ?: "Could not read file header.", e)
        }
      }
    }

    AsyncFunction("evaluatePassphrase") { passphrase: String, promise: Promise ->
      ioScope.launch {
        try {
          val summary = evaluatePassphraseStrength(passphrase)
          promise.resolve(
            mapOf(
              "score" to summary.score.toInt(),
              "label" to summary.label,
              "crackTimeDisplay" to summary.crackTimeDisplay,
              "warning" to summary.warning,
              "suggestions" to summary.suggestions
            )
          )
        } catch (e: Exception) {
          promise.reject("STRENGTH_FAILED", e.message ?: "Passphrase evaluation failed.", e)
        }
      }
    }

    AsyncFunction("encryptUri") { uriString: String, passphrase: String, promise: Promise ->
      runCryptoOperation(isEncrypt = true, uriString = uriString, passphrase = passphrase, promise = promise)
    }

    AsyncFunction("decryptUri") { uriString: String, passphrase: String, promise: Promise ->
      runCryptoOperation(isEncrypt = false, uriString = uriString, passphrase = passphrase, promise = promise)
    }

    AsyncFunction("cancelOperation") { promise: Promise ->
      copyCancelled.set(true)
      activeOperation.get()?.cancel()
      promise.resolve(null)
    }

    AsyncFunction("shareFile") { uriString: String, mimeType: String?, promise: Promise ->
      val activity = appContext.currentActivity
      val context = appContext.reactContext
      if (activity == null || context == null) {
        promise.reject("NO_ACTIVITY", "No active Android activity available to share file.", null)
        return@AsyncFunction
      }
      try {
        val rawUri = Uri.parse(uriString)
        val shareUri = if (rawUri.scheme == "file" && rawUri.path != null) {
          FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", File(rawUri.path!!))
        } else {
          rawUri
        }
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
          type = mimeType ?: "*/*"
          putExtra(Intent.EXTRA_STREAM, shareUri)
          addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        activity.startActivity(Intent.createChooser(sendIntent, "Share file"))
        promise.resolve(null)
      } catch (e: Exception) {
        promise.reject("SHARE_FAILED", e.message ?: "Failed to open share sheet.", e)
      }
    }

    AsyncFunction("saveToSaf") { sourceUriString: String, filename: String, promise: Promise ->
      val activity = appContext.currentActivity
      if (activity == null) {
        promise.reject("NO_ACTIVITY", "No active Android activity available to save file.", null)
        return@AsyncFunction
      }
      if (pendingSafPromise != null) {
        promise.reject("SAF_BUSY", "A save dialog is already open.", null)
        return@AsyncFunction
      }
      pendingSafPromise = promise
      pendingSafSourceUri = Uri.parse(sourceUriString)
      val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = "*/*"
        putExtra(Intent.EXTRA_TITLE, filename)
      }
      try {
        activity.startActivityForResult(intent, REQUEST_SAVE_SAF)
      } catch (e: Exception) {
        pendingSafPromise = null
        pendingSafSourceUri = null
        promise.reject("SAF_ERROR", e.message ?: "Failed to launch save dialog.", e)
      }
    }
  }

  private fun runCryptoOperation(
    isEncrypt: Boolean,
    uriString: String,
    passphrase: String,
    promise: Promise
  ) {
    val context = appContext.reactContext
    if (context == null) {
      promise.reject("NO_CONTEXT", "Android context is not available.", null)
      return
    }
    if (activeOperation.get() != null) {
      promise.reject("OPERATION_BUSY", "Another encryption or decryption operation is already running.", null)
      return
    }

    copyCancelled.set(false)

    ioScope.launch {
      val workRoot = File(context.cacheDir, WORK_DIR_NAME)
      val sessionDir = File(workRoot, UUID.randomUUID().toString())
      val outputDir = File(sessionDir, "out")
      val operation = FfiOperation()

      if (!activeOperation.compareAndSet(null, operation)) {
        promise.reject("OPERATION_BUSY", "Another operation is already running.", null)
        return@launch
      }

      try {
        val sourceUri = Uri.parse(uriString)
        val meta = resolveFileMetadata(context, sourceUri)
        val displayName = (meta["name"] as? String).orEmpty().ifBlank { "file" }
        val reportedSize = (meta["sizeBytes"] as? Long) ?: 0L

        if (reportedSize > MAX_FILE_SIZE_BYTES) {
          promise.reject(
            "FILE_TOO_LARGE",
            "Files larger than 1 GiB are not supported on Malaka Mobile.",
            null
          )
          return@launch
        }

        val requiredSpace = (reportedSize * 2L) + STORAGE_HEADROOM_BYTES
        val availableSpace = getAvailableBytes(context.cacheDir)
        if (reportedSize > 0L && availableSpace < requiredSpace) {
          promise.reject(
            "INSUFFICIENT_STORAGE",
            "Not enough free device storage to safely process this file.",
            null
          )
          return@launch
        }

        if (!outputDir.mkdirs()) {
          throw IOException("Failed to create temporary staging directory.")
        }

        val stagedInput = File(sessionDir, "input.bin")
        sendEvent(
          "onProgress",
          mapOf(
            "stage" to "Staging",
            "bytesProcessed" to 0L,
            "totalBytes" to reportedSize,
            "percent" to 0
          )
        )

        val copiedSize = copyUriToFile(context, sourceUri, stagedInput, MAX_FILE_SIZE_BYTES)
        if (copyCancelled.get()) {
          promise.reject("CANCELLED", "Operation cancelled.", null)
          return@launch
        }
        if (copiedSize == 0L) {
          promise.reject("EMPTY_FILE", "The selected file is empty.", null)
          return@launch
        }

        var lastEmitMs = 0L
        val listener = object : FfiProgressListener {
          override fun onProgress(update: FfiProgressUpdate) {
            val now = System.currentTimeMillis()
            val percent = if (update.totalBytes > 0uL) {
              ((update.bytesProcessed.toDouble() / update.totalBytes.toDouble()) * 100.0)
                .toInt()
                .coerceIn(0, 100)
            } else {
              0
            }
            if (now - lastEmitMs >= 50L || percent >= 100 || update.stage == FfiOperationStage.DERIVING_KEY || update.stage == FfiOperationStage.FINALIZING) {
              lastEmitMs = now
              sendEvent(
                "onProgress",
                mapOf(
                  "stage" to update.stage.name,
                  "bytesProcessed" to update.bytesProcessed.toLong(),
                  "totalBytes" to update.totalBytes.toLong(),
                  "percent" to percent
                )
              )
            }
          }
        }

        val outputPath = if (isEncrypt) {
          operation.encryptFile(
            inputPath = stagedInput.absolutePath,
            outputDir = outputDir.absolutePath,
            displayName = displayName,
            passphrase = passphrase,
            listener = listener
          )
        } else {
          operation.decryptFile(
            inputPath = stagedInput.absolutePath,
            outputDir = outputDir.absolutePath,
            passphrase = passphrase,
            listener = listener
          )
        }

        val producedFile = File(outputPath)
        if (!producedFile.exists() || !producedFile.isFile) {
          throw IOException("Expected output file was not produced.")
        }

        val committed = commitOutputToDownloads(context, producedFile)
        promise.resolve(committed)
      } catch (e: FfiException) {
        val code = when (e) {
          is FfiException.Cancelled -> "CANCELLED"
          is FfiException.DirectoryPayloadNotSupported,
          is FfiException.DirectoryNotSupported -> "DIRECTORY_NOT_SUPPORTED"
          is FfiException.AuthenticationFailed -> "AUTH_FAILED"
          is FfiException.FileTooLarge -> "FILE_TOO_LARGE"
          else -> if (copyCancelled.get()) "CANCELLED" else "CRYPTO_ERROR"
        }
        promise.reject(code, ffiExceptionReason(e), e)
      } catch (e: Exception) {
        val code = if (copyCancelled.get()) "CANCELLED" else "OPERATION_FAILED"
        promise.reject(code, e.message ?: "Operation failed.", e)
      } finally {
        activeOperation.compareAndSet(operation, null)
        try {
          operation.close()
        } catch (_: Exception) {
          // Best-effort native handle release.
        }
        sessionDir.deleteRecursively()
      }
    }
  }

  private fun handlePickFileResult(resultCode: Int, data: Intent?) {
    val promise = pendingPickPromise ?: return
    pendingPickPromise = null
    if (resultCode != Activity.RESULT_OK || data?.data == null) {
      promise.resolve(null)
      return
    }
    val context = appContext.reactContext
    if (context == null) {
      promise.reject("NO_CONTEXT", "Android context is not available.", null)
      return
    }
    val uri = data.data!!
    promise.resolve(resolveFileMetadata(context, uri))
  }

  private fun handleSaveSafResult(resultCode: Int, data: Intent?) {
    val promise = pendingSafPromise ?: return
    val sourceUri = pendingSafSourceUri
    pendingSafPromise = null
    pendingSafSourceUri = null

    if (resultCode != Activity.RESULT_OK || data?.data == null || sourceUri == null) {
      promise.resolve(null)
      return
    }
    val context = appContext.reactContext
    if (context == null) {
      promise.reject("NO_CONTEXT", "Android context is not available.", null)
      return
    }
    val destUri = data.data!!
    ioScope.launch {
      try {
        context.contentResolver.openInputStream(sourceUri)?.use { input ->
          context.contentResolver.openOutputStream(destUri, "w")?.use { output ->
            input.copyTo(output, bufferSize = 65_536)
          } ?: throw IOException("Could not open destination file for writing.")
        } ?: throw IOException("Could not open source file for reading.")
        promise.resolve(destUri.toString())
      } catch (e: Exception) {
        promise.reject("SAF_COPY_FAILED", e.message ?: "Failed to save copy to selected folder.", e)
      }
    }
  }

  private fun commitOutputToDownloads(context: Context, sourceFile: File): Map<String, Any> {
    val baseName = sourceFile.name
    val sizeBytes = sourceFile.length()

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      val resolver = context.contentResolver
      val relativePath = "${Environment.DIRECTORY_DOWNLOADS}/$DOWNLOADS_SUBDIR"
      val values = ContentValues().apply {
        put(MediaStore.Downloads.DISPLAY_NAME, baseName)
        put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
        put(MediaStore.Downloads.RELATIVE_PATH, relativePath)
        put(MediaStore.Downloads.IS_PENDING, 1)
      }
      val itemUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
        ?: throw IOException("Failed to create destination entry in Downloads/$DOWNLOADS_SUBDIR.")

      try {
        resolver.openOutputStream(itemUri, "w")?.use { out ->
          FileInputStream(sourceFile).use { input ->
            input.copyTo(out, bufferSize = 65_536)
          }
        } ?: throw IOException("Failed to open destination stream in Downloads.")

        val publishValues = ContentValues().apply {
          put(MediaStore.Downloads.IS_PENDING, 0)
        }
        resolver.update(itemUri, publishValues, null, null)

        val finalDisplayName = queryDisplayName(context, itemUri) ?: baseName
        return mapOf(
          "outputUri" to itemUri.toString(),
          "displayName" to finalDisplayName,
          "savedLocationLabel" to "Downloads/$DOWNLOADS_SUBDIR/$finalDisplayName",
          "sizeBytes" to sizeBytes
        )
      } catch (e: Exception) {
        resolver.delete(itemUri, null, null)
        throw e
      }
    } else {
      @Suppress("DEPRECATION")
      val downloadsDir = File(
        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
        DOWNLOADS_SUBDIR
      )
      downloadsDir.mkdirs()
      val destFile = resolveUniqueFile(downloadsDir, baseName)
      FileInputStream(sourceFile).use { input ->
        FileOutputStream(destFile).use { out ->
          input.copyTo(out, bufferSize = 65_536)
        }
      }
      val contentUri = FileProvider.getUriForFile(
        context,
        "${context.packageName}.fileprovider",
        destFile
      )
      return mapOf(
        "outputUri" to contentUri.toString(),
        "displayName" to destFile.name,
        "savedLocationLabel" to "Downloads/$DOWNLOADS_SUBDIR/${destFile.name}",
        "sizeBytes" to sizeBytes
      )
    }
  }

  private fun resolveUniqueFile(dir: File, filename: String): File {
    var candidate = File(dir, filename)
    if (!candidate.exists()) return candidate
    val dotIndex = filename.lastIndexOf('.')
    val stem = if (dotIndex > 0) filename.substring(0, dotIndex) else filename
    val ext = if (dotIndex > 0) filename.substring(dotIndex) else ""
    var counter = 1
    while (candidate.exists()) {
      candidate = File(dir, "$stem ($counter)$ext")
      counter += 1
    }
    return candidate
  }

  private fun copyUriToFile(context: Context, uri: Uri, destination: File, maxBytes: Long): Long {
    var totalCopied = 0L
    val buffer = ByteArray(65_536)
    context.contentResolver.openInputStream(uri)?.use { input ->
      FileOutputStream(destination).use { output ->
        while (true) {
          if (copyCancelled.get()) {
            return totalCopied
          }
          val read = input.read(buffer)
          if (read <= 0) break
          totalCopied += read.toLong()
          if (totalCopied > maxBytes) {
            throw IOException("Files larger than 1 GiB are not supported on Malaka Mobile.")
          }
          output.write(buffer, 0, read)
        }
      }
    } ?: throw IOException("Unable to read the selected file.")
    return totalCopied
  }

  private fun readPrefixBytes(context: Context, uri: Uri, maxBytes: Int): ByteArray {
    val buffer = ByteArray(maxBytes)
    var offset = 0
    context.contentResolver.openInputStream(uri)?.use { input ->
      while (offset < maxBytes) {
        val read = input.read(buffer, offset, maxBytes - offset)
        if (read <= 0) break
        offset += read
      }
    } ?: throw IOException("Unable to open file for inspection.")
    return if (offset == maxBytes) buffer else buffer.copyOf(offset)
  }

  private fun resolveFileMetadata(context: Context, uri: Uri): Map<String, Any?> {
    var name: String? = null
    var sizeBytes = 0L

    context.contentResolver.query(
      uri,
      arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
      null,
      null,
      null
    )?.use { cursor ->
      if (cursor.moveToFirst()) {
        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
        val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
        if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
          name = cursor.getString(nameIdx)
        }
        if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
          sizeBytes = cursor.getLong(sizeIdx)
        }
      }
    }

    if (name.isNullOrBlank()) {
      name = uri.lastPathSegment?.substringAfterLast('/') ?: "file"
    }
    val mimeType = context.contentResolver.getType(uri)

    return mapOf(
      "uri" to uri.toString(),
      "name" to name!!,
      "sizeBytes" to sizeBytes,
      "mimeType" to mimeType
    )
  }

  private fun queryDisplayName(context: Context, uri: Uri): String? {
    context.contentResolver.query(
      uri,
      arrayOf(OpenableColumns.DISPLAY_NAME),
      null,
      null,
      null
    )?.use { cursor ->
      if (cursor.moveToFirst()) {
        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
        if (idx >= 0 && !cursor.isNull(idx)) {
          return cursor.getString(idx)
        }
      }
    }
    return null
  }

  private fun extractSharedUri(intent: Intent?): Uri? {
    if (intent == null) return null
    return when (intent.action) {
      Intent.ACTION_VIEW -> intent.data
      Intent.ACTION_SEND -> {
        @Suppress("DEPRECATION")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
          intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
          intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }
      }
      else -> null
    }
  }

  private fun getAvailableBytes(dir: File): Long {
    val stat = StatFs(dir.absolutePath)
    return stat.availableBytes
  }

  private fun wipeStaleWorkDir() {
    val context = appContext.reactContext ?: return
    val workRoot = File(context.cacheDir, WORK_DIR_NAME)
    if (workRoot.exists()) {
      workRoot.deleteRecursively()
    }
  }

  private fun ffiExceptionReason(e: FfiException): String = when (e) {
    is FfiException.InvalidMagic -> e.reason
    is FfiException.UnsupportedVersion -> e.reason
    is FfiException.UnsupportedAuthMode -> e.reason
    is FfiException.DirectoryNotSupported -> e.reason
    is FfiException.DirectoryPayloadNotSupported -> e.reason
    is FfiException.AuthenticationFailed -> e.reason
    is FfiException.CorruptedData -> e.reason
    is FfiException.FileTooLarge -> e.reason
    is FfiException.InvalidFilename -> e.reason
    is FfiException.Cancelled -> e.reason
    is FfiException.IoException -> e.reason
    is FfiException.InternalException -> e.reason
  }

  private fun nonMlkInspectResult(): Map<String, Any?> = mapOf(
    "isMlk" to false,
    "formatVersion" to null,
    "keyType" to null,
    "payloadKind" to null,
    "isSupported" to true,
    "unsupportedReason" to null
  )
}
