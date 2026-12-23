package uz.shielduz.guard.protection

/**
 * Hard guard preventing ShieldUZ Guard from ever disabling, quarantining,
 * alerting destructively on, or uninstalling itself during APK downloads or scans.
 */
object SelfProtectionGuard {

    private val KNOWN_SELF_PACKAGES = setOf(
        "uz.shielduz.guard",
        "uz.shielduz.guard.debug"
    )

    fun isSelfProtected(targetPackage: String?, ownPackageName: String): Boolean {
        val target = targetPackage?.trim().orEmpty()
        if (target.isEmpty()) return false
        return target.equals(ownPackageName.trim(), ignoreCase = true) ||
            target.lowercase() in KNOWN_SELF_PACKAGES
    }
}
