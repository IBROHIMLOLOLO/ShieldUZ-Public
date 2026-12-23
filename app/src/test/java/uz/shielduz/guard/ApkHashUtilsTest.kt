package uz.shielduz.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import uz.shielduz.guard.protection.ApkHashUtils

class ApkHashUtilsTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `computeSha256 matches known digest for sample content`() {
        val sample = tempFolder.newFile("sample.apk")
        val content = "ShieldUZ-Guard-Test".toByteArray(Charsets.UTF_8)
        sample.writeBytes(content)

        val expected = java.security.MessageDigest.getInstance("SHA-256")
            .digest(content)
            .joinToString("") { "%02x".format(it) }
        val computed = ApkHashUtils.computeSha256(sample)

        assertEquals(64, computed?.length)
        assertEquals(expected, computed)
    }

    @Test
    fun `computeSha256 matches exact empty file digest`() {
        val empty = tempFolder.newFile("empty.apk")
        val computed = ApkHashUtils.computeSha256(empty)
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            computed
        )
    }

    @Test
    fun `isApkFile handles case and hidden temp files`() {
        assertTrue(ApkHashUtils.isApkFile("bank.apk"))
        assertTrue(ApkHashUtils.isApkFile("App_v2.APK"))
        assertFalse(ApkHashUtils.isApkFile(".hidden.apk"))
        assertFalse(ApkHashUtils.isApkFile("photo.jpg"))
        assertFalse(ApkHashUtils.isApkFile("download.apk.part"))
    }
}
