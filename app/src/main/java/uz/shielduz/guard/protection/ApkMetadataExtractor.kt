package uz.shielduz.guard.protection

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import uz.shielduz.guard.data.model.ApkMetadata
import java.io.File
import java.security.MessageDigest

/**
 * Extracts APK/installed-app identity metadata:
 * - file_sha256 (lowercase hex)
 * - cert_sha256 (uppercase hex, no colons) via GET_SIGNING_CERTIFICATES (API 28+) or GET_SIGNATURES
 * - installer_package via getInstallSourceInfo (API 30+) or getInstallerPackageName
 * - requestedPermissions
 */
object ApkMetadataExtractor {

    const val GOOGLE_PLAY_INSTALLER = "com.android.vending"

    fun extractFromApkFile(context: Context, file: File, fileSha256: String): ApkMetadata? {
        if (!file.exists() || !file.isFile || !file.name.endsWith(".apk", ignoreCase = true)) {
            return null
        }
        val pm = context.packageManager
        val flags = signingFlags() or PackageManager.GET_PERMISSIONS
        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    file.absolutePath,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(file.absolutePath, flags)
            }
        }.getOrNull() ?: return null

        pkgInfo.applicationInfo?.let { appInfo ->
            appInfo.sourceDir = file.absolutePath
            appInfo.publicSourceDir = file.absolutePath
        }
        val label = pkgInfo.applicationInfo?.let { appInfo ->
            runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrNull()
        }?.takeIf { it.isNotBlank() } ?: file.name

        val certs = extractCertFingerprints(pkgInfo)
        return ApkMetadata(
            packageName = pkgInfo.packageName,
            appLabel = label,
            fileSha256 = fileSha256.lowercase(),
            certSha256 = certs.firstOrNull(),
            allCertSha256 = certs,
            installerPackage = null, // APK files on disk are sideloaded
            requestedPermissions = pkgInfo.requestedPermissions?.toList().orEmpty()
        )
    }

    fun extractFromInstalledPackage(
        context: Context,
        packageName: String,
        fileSha256: String
    ): ApkMetadata? {
        val pm = context.packageManager
        val flags = signingFlags() or PackageManager.GET_PERMISSIONS
        val pkgInfo = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, flags)
            }
        }.getOrNull() ?: return null

        val label = pkgInfo.applicationInfo?.let { appInfo ->
            runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrNull()
        }?.takeIf { it.isNotBlank() } ?: packageName

        val certs = extractCertFingerprints(pkgInfo)
        val installer = getInstallerPackage(pm, packageName)

        return ApkMetadata(
            packageName = pkgInfo.packageName ?: packageName,
            appLabel = label,
            fileSha256 = fileSha256.lowercase(),
            certSha256 = certs.firstOrNull(),
            allCertSha256 = certs,
            installerPackage = installer,
            requestedPermissions = pkgInfo.requestedPermissions?.toList().orEmpty()
        )
    }

    private fun signingFlags(): Int {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
    }

    private fun extractCertFingerprints(pkgInfo: PackageInfo): List<String> {
        val rawSignatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = pkgInfo.signingInfo
            if (signingInfo != null) {
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else null
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.signatures
        } ?: return emptyList()

        return rawSignatures.mapNotNull { signature ->
            runCatching {
                val digest = MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                digest.toUpperHexNoColons()
            }.getOrNull()
        }.distinct()
    }

    private fun getInstallerPackage(pm: PackageManager, packageName: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val info = pm.getInstallSourceInfo(packageName)
                info.installingPackageName ?: info.initiatingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    private fun ByteArray.toUpperHexNoColons(): String {
        val hexChars = "0123456789ABCDEF"
        val out = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }
}
