package uz.shielduz.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.protection.ApkHashUtils
import uz.shielduz.guard.protection.LocalThreatAnalyzer
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class LocalThreatAnalyzerTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `isEicarFile detects plain EICAR test file and zipped EICAR`() {
        val eicarTxt = tempFolder.newFile("eicar.com.txt")
        eicarTxt.writeText(LocalThreatAnalyzer.EICAR_SIGNATURE, Charsets.ISO_8859_1)
        assertTrue(LocalThreatAnalyzer.isEicarFile(eicarTxt))

        val eicarZip = tempFolder.newFile("eicar_com.zip")
        ZipOutputStream(FileOutputStream(eicarZip)).use { zos ->
            zos.putNextEntry(ZipEntry("eicar.com"))
            zos.write(LocalThreatAnalyzer.EICAR_SIGNATURE.toByteArray(Charsets.ISO_8859_1))
            zos.closeEntry()
        }
        assertTrue(LocalThreatAnalyzer.isEicarFile(eicarZip))

        val cleanTxt = tempFolder.newFile("notes.txt")
        cleanTxt.writeText("Salom ShieldUZ", Charsets.UTF_8)
        assertFalse(LocalThreatAnalyzer.isEicarFile(cleanTxt))
    }

    @Test
    fun `sideloaded banking trojan combo scores as MALWARE`() {
        val report = LocalThreatAnalyzer.analyzePermissions(
            requestedPermissions = listOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.READ_SMS",
                "android.permission.INTERNET"
            ),
            isFromGooglePlay = false
        )
        assertEquals(RiskLevel.HIGH, report.riskLevel)
        assertTrue(report.riskScore >= 70)
        assertTrue(report.threatLabel!!.contains("Banking trojan"))
    }

    @Test
    fun `common permissions are capped at +12 and never flag legitimate apps`() {
        val commonHeavy = LocalThreatAnalyzer.analyzePermissions(
            requestedPermissions = listOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_CONTACTS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.BLUETOOTH",
                "android.permission.VIBRATE",
                "android.permission.INTERNET"
            ),
            isFromGooglePlay = false
        )
        assertEquals(RiskLevel.SAFE, commonHeavy.riskLevel)
        assertEquals(12, commonHeavy.riskScore)
    }

    @Test
    fun `google play bonus and VT harmless bonus reduce false positives`() {
        val elevatedPlay = LocalThreatAnalyzer.analyzePermissions(
            requestedPermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.QUERY_ALL_PACKAGES",
                "android.permission.CAMERA"
            ),
            isFromGooglePlay = true
        )
        // 10 + 10 + 2 - 20 = 2 -> SAFE
        assertEquals(2, elevatedPlay.riskScore)
        assertEquals(RiskLevel.SAFE, elevatedPlay.riskLevel)

        val vtHarmless = LocalThreatAnalyzer.analyzePermissions(
            requestedPermissions = listOf(
                "android.permission.RECEIVE_SMS",
                "android.permission.CAMERA"
            ),
            isFromGooglePlay = false,
            externalTrustBonus = -30
        )
        // 25 + 2 + 15 (sideloaded >=25) - 30 = 12 -> SAFE
        assertEquals(12, vtHarmless.riskScore)
        assertEquals(RiskLevel.SAFE, vtHarmless.riskLevel)
    }

    @Test
    fun `overlay plus SMS theft combo scores as MALWARE`() {
        val report = LocalThreatAnalyzer.analyzePermissions(
            requestedPermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.RECEIVE_SMS"
            ),
            isFromGooglePlay = false
        )
        // 10 + 25 + 35 + 15 = 85 -> MALWARE
        assertEquals(RiskLevel.HIGH, report.riskLevel)
        assertEquals(85, report.riskScore)
    }

    @Test
    fun `isScannableFile accepts apk, xapk, apkm, zip, and eicar test files`() {
        assertTrue(ApkHashUtils.isScannableFile("bank.apk"))
        assertTrue(ApkHashUtils.isScannableFile("game.xapk"))
        assertTrue(ApkHashUtils.isScannableFile("bundle.apkm"))
        assertTrue(ApkHashUtils.isScannableFile("archive.zip"))
        assertTrue(ApkHashUtils.isScannableFile("eicar.com"))
        assertTrue(ApkHashUtils.isScannableFile("eicar.com.txt"))
        assertTrue(ApkHashUtils.isScannableFile("eicar_com.zip"))
        assertFalse(ApkHashUtils.isScannableFile("photo.jpg"))
        assertFalse(ApkHashUtils.isScannableFile(".hidden.apk"))
    }
}
