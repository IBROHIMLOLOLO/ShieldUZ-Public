package uz.shielduz.guard.protection

/**
 * Layer 1 — Offline registry of verified official Android signing certificate SHA-256
 * fingerprints (uppercase hex, no colons).
 *
 * Supports multiple valid certificates per package_name to handle key rotation
 * and release/debug variants safely.
 *
 * Check runs BEFORE heuristic scoring:
 * - Exact (package_name + cert_sha256) match -> Verified (SAFE, score 0)
 * - Known official package with mismatched cert_sha256 -> ModOrTampered (MALWARE, score 100)
 * - Unknown package or unreadable cert -> Unknown (proceeds to Layer 2 / Layer 3)
 */
data class TrustedAppEntry(
    val displayName: String,
    val validCertSha256: Set<String>
)

sealed interface TrustedSignerCheck {
    data class Verified(val appName: String) : TrustedSignerCheck
    data class ModOrTampered(val appName: String, val reason: String) : TrustedSignerCheck
    data object Unknown : TrustedSignerCheck
}

object TrustedSigners {

    private val registry: Map<String, TrustedAppEntry> = mapOf(
        // Telegram (Play Store & direct official APK)
        "org.telegram.messenger" to TrustedAppEntry(
            displayName = "Telegram",
            validCertSha256 = setOf(
                "49C1522548EBACD46CE322B6FD47F6092BB745D0F88082145CAF35E14DCC38E1"
            )
        ),
        "org.telegram.messenger.web" to TrustedAppEntry(
            displayName = "Telegram",
            validCertSha256 = setOf(
                "49C1522548EBACD46CE322B6FD47F6092BB745D0F88082145CAF35E14DCC38E1"
            )
        ),
        // OpenAI ChatGPT
        "com.openai.chatgpt" to TrustedAppEntry(
            displayName = "ChatGPT",
            validCertSha256 = setOf(
                "B24F4BFBB3CF293F938703B9D87027C1102CC36DC4FA206910E08927DB40473C"
            )
        ),
        // Huawei Health
        "com.huawei.health" to TrustedAppEntry(
            displayName = "Huawei Health",
            validCertSha256 = setOf(
                "B92825C2BD5D6D6D1E7F39EECD17843B7D9016F611136B75441BC6F4D3F00F05"
            )
        ),
        // Huawei Mobile Services (HMS Core)
        "com.huawei.hwid" to TrustedAppEntry(
            displayName = "HMS Core",
            validCertSha256 = setOf(
                "B92825C2BD5D6D6D1E7F39EECD17843B7D9016F611136B75441BC6F4D3F00F05"
            )
        ),
        // Huawei AppGallery (regional/platform cert rotation set)
        "com.huawei.appmarket" to TrustedAppEntry(
            displayName = "Huawei AppGallery",
            validCertSha256 = setOf(
                "A9436644E0BD71FF512C63839F8AC27114399F36956958688555DFCC63257EDE",
                "B92825C2BD5D6D6D1E7F39EECD17843B7D9016F611136B75441BC6F4D3F00F05"
            )
        ),
        // Xiaomi Mi Fitness (current Android 13+ & previous official key)
        "com.xiaomi.wearable" to TrustedAppEntry(
            displayName = "Mi Fitness",
            validCertSha256 = setOf(
                "3FB18466B99CE7DCF5B85D4C326D88B04E076671A01259A143969905D54E0F1A",
                "B031FE98A4DBB0D4D82661787F25DE643182B378E9EF632D8ADEA75AAB58F2D8"
            )
        ),
        // WhatsApp
        "com.whatsapp" to TrustedAppEntry(
            displayName = "WhatsApp",
            validCertSha256 = setOf(
                "3987D043D10AEFAF5A8710B3671418FE57E0E19B653C9DF82558FEB5FFCE5D44"
            )
        ),
        // Instagram (Meta Platforms Inc. + legacy Instagram Inc. key)
        "com.instagram.android" to TrustedAppEntry(
            displayName = "Instagram",
            validCertSha256 = setOf(
                "3A10C50C18BA937506C2875E9047BE74F8FD8B86FAE2FF9FEAA50A81FCB4C014",
                "5F3E50F435583C9AE626302A71F7340044087A7E2C60ADACFC254205A993E305"
            )
        ),
        // Google Chrome
        "com.android.chrome" to TrustedAppEntry(
            displayName = "Google Chrome",
            validCertSha256 = setOf(
                "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
            )
        ),
        // YouTube (current + legacy official Google keys)
        "com.google.android.youtube" to TrustedAppEntry(
            displayName = "YouTube",
            validCertSha256 = setOf(
                "5AAD2BEE6DB95D17E05A08D7D1E64C10A1511879154483916B6AE6C7FD9CB0C6",
                "3D7A1223019AA39D9EA0E3436AB7C0896BFB4FB679F4DE5FE7C23F326C8F994A"
            )
        ),
        // Gmail
        "com.google.android.gm" to TrustedAppEntry(
            displayName = "Gmail",
            validCertSha256 = setOf(
                "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
            )
        )
        // ShieldUZ Guard self release/debug certs are also protected dynamically via SelfProtectionGuard.
        // Add pinned release/debug SHA-256 certs below once signed with your production keystore:
        // "uz.shielduz.guard" to TrustedAppEntry("ShieldUZ Guard", setOf("<RELEASE_SHA256>")),
        // "uz.shielduz.guard.debug" to TrustedAppEntry("ShieldUZ Guard", setOf("<DEBUG_SHA256>")),
    )

    fun normalizeFingerprint(raw: String?): String {
        return raw?.replace(":", "")?.replace(" ", "")?.trim()?.uppercase().orEmpty()
    }

    /**
     * Checks an app's package name and extracted signing certificate SHA-256(s).
     * - ShieldUZ Guard's own packages -> Verified SAFE (never flags itself)
     * - Exact match -> Verified (SAFE, score 0)
     * - Trusted package name + non-matching non-empty cert -> ModOrTampered (MALWARE, score 100)
     * - Unknown package or unreadable cert -> Unknown (proceed to Layer 2 / Layer 3)
     */
    fun verify(packageName: String?, certFingerprints: Collection<String>): TrustedSignerCheck {
        val pkg = packageName?.trim().orEmpty()
        if (pkg.isEmpty()) return TrustedSignerCheck.Unknown

        if (SelfProtectionGuard.isSelfProtected(pkg, "uz.shielduz.guard")) {
            return TrustedSignerCheck.Verified("ShieldUZ Guard")
        }

        val entry = registry[pkg] ?: return TrustedSignerCheck.Unknown

        val normalizedCerts = certFingerprints.map(::normalizeFingerprint).filter { it.isNotEmpty() }
        if (normalizedCerts.isEmpty()) {
            return TrustedSignerCheck.Unknown
        }

        val matches = normalizedCerts.any { it in entry.validCertSha256 }
        return if (matches) {
            TrustedSignerCheck.Verified(entry.displayName)
        } else {
            TrustedSignerCheck.ModOrTampered(
                appName = entry.displayName,
                reason = "MOD_OR_TAMPERED: Imzo mos emas — o‘zgartirilgan yoki soxta ${entry.displayName}"
            )
        }
    }

    fun verify(packageName: String?, certSha256: String?): TrustedSignerCheck {
        val certs = if (certSha256.isNullOrBlank()) emptyList() else listOf(certSha256)
        return verify(packageName, certs)
    }

    fun getTrustedAppName(packageName: String?): String? = registry[packageName?.trim()]?.displayName
}
