package uz.shielduz.guard

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.shielduz.guard.data.model.WebThreatIntelOutcome
import uz.shielduz.guard.data.remote.WebThreatIntelClient
import uz.shielduz.guard.protection.SelfProtectionGuard
import uz.shielduz.guard.protection.TrustedSignerCheck
import uz.shielduz.guard.protection.TrustedSigners

class WebThreatIntelAndSignersTest {

    @Test
    fun `shieldUZ self-protection blocks uninstall, quarantine, and alert actions on itself`() {
        assertTrue(SelfProtectionGuard.isSelfProtected("uz.shielduz.guard", "uz.shielduz.guard"))
        assertTrue(SelfProtectionGuard.isSelfProtected("uz.shielduz.guard.debug", "uz.shielduz.guard"))
        assertTrue(SelfProtectionGuard.isSelfProtected("com.custom.self", "com.custom.self"))
        assertFalse(SelfProtectionGuard.isSelfProtected("com.evil.trojan", "uz.shielduz.guard"))
        assertFalse(SelfProtectionGuard.isSelfProtected(null, "uz.shielduz.guard"))

        val selfVerify = TrustedSigners.verify("uz.shielduz.guard", "ANY_DEBUG_OR_RELEASE_CERT")
        assertTrue(selfVerify is TrustedSignerCheck.Verified)
        assertEquals("ShieldUZ Guard", (selfVerify as TrustedSignerCheck.Verified).appName)
    }

    @Test
    fun `official Huawei Health, HMS Core, AppGallery, and Mi Fitness verify as SAFE`() {
        val huaweiHealth = TrustedSigners.verify(
            "com.huawei.health",
            "B92825C2BD5D6D6D1E7F39EECD17843B7D9016F611136B75441BC6F4D3F00F05"
        )
        assertTrue(huaweiHealth is TrustedSignerCheck.Verified)
        assertEquals("Huawei Health", (huaweiHealth as TrustedSignerCheck.Verified).appName)

        val hmsCore = TrustedSigners.verify(
            "com.huawei.hwid",
            "b9:28:25:c2:bd:5d:6d:6d:1e:7f:39:ee:cd:17:84:3b:7d:90:16:f6:11:13:6b:75:44:1b:c6:f4:d3:f0:0f:05"
        )
        assertTrue(hmsCore is TrustedSignerCheck.Verified)

        val appGallery = TrustedSigners.verify(
            "com.huawei.appmarket",
            "A9436644E0BD71FF512C63839F8AC27114399F36956958688555DFCC63257EDE"
        )
        assertTrue(appGallery is TrustedSignerCheck.Verified)

        val miFitness = TrustedSigners.verify(
            "com.xiaomi.wearable",
            "3FB18466B99CE7DCF5B85D4C326D88B04E076671A01259A143969905D54E0F1A"
        )
        assertTrue(miFitness is TrustedSignerCheck.Verified)
    }

    @Test
    fun `modified Huawei Health cert is flagged as MOD_OR_TAMPERED`() {
        val tampered = TrustedSigners.verify(
            "com.huawei.health",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
        assertTrue(tampered is TrustedSignerCheck.ModOrTampered)
        val result = tampered as TrustedSignerCheck.ModOrTampered
        assertEquals("Huawei Health", result.appName)
        assertTrue(result.reason.startsWith("MOD_OR_TAMPERED:"))
    }

    @Test
    fun `official Telegram and ChatGPT pass TrustedSigners as Verified SAFE`() {
        val telegramCheck = TrustedSigners.verify(
            "org.telegram.messenger",
            "49c1522548ebacd46ce322b6fd47f6092bb745d0f88082145caf35e14dcc38e1"
        )
        assertTrue(telegramCheck is TrustedSignerCheck.Verified)
        assertEquals("Telegram", (telegramCheck as TrustedSignerCheck.Verified).appName)

        val chatGptCheck = TrustedSigners.verify(
            "com.openai.chatgpt",
            "B2:4F:4B:FB:B3:CF:29:3F:93:87:03:B9:D8:70:27:C1:10:2C:C3:6D:C4:FA:20:69:10:E0:89:27:DB:40:47:3C"
        )
        assertTrue(chatGptCheck is TrustedSignerCheck.Verified)
        assertEquals("ChatGPT", (chatGptCheck as TrustedSignerCheck.Verified).appName)
    }

    @Test
    fun `fake Telegram with mismatched cert_sha256 is flagged as MOD_OR_TAMPERED`() {
        val fakeCheck = TrustedSigners.verify(
            "org.telegram.messenger",
            "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF"
        )
        assertTrue(fakeCheck is TrustedSignerCheck.ModOrTampered)
        assertTrue((fakeCheck as TrustedSignerCheck.ModOrTampered).reason.contains("Telegram"))
    }

    @Test
    fun `VirusTotal malicious gte 3 returns MALWARE and harmless returns trust bonus`() {
        val vtMalwareJson = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": { "malicious": 5, "suspicious": 1, "harmless": 0, "undetected": 64 }
                }
              }
            }
        """.trimIndent()
        val mal = WebThreatIntelClient.parseVirusTotalResponse("hash1", vtMalwareJson)
        assertTrue(mal is WebThreatIntelOutcome.Malware)
        val malResult = mal as WebThreatIntelOutcome.Malware
        assertTrue(malResult.score in 95..100)
        assertEquals("Detected by 5 security engines (VirusTotal)", malResult.reason)

        val vtSuspiciousJson = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": { "malicious": 1, "suspicious": 0, "harmless": 12, "undetected": 50 }
                }
              }
            }
        """.trimIndent()
        val susp = WebThreatIntelClient.parseVirusTotalResponse("hash2", vtSuspiciousJson)
        assertTrue(susp is WebThreatIntelOutcome.Suspicious)
        assertTrue((susp as WebThreatIntelOutcome.Suspicious).score in 55..65)

        val vtHarmlessJson = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": { "malicious": 0, "suspicious": 0, "harmless": 18, "undetected": 52 }
                }
              }
            }
        """.trimIndent()
        val clean = WebThreatIntelClient.parseVirusTotalResponse("hash3", vtHarmlessJson)
        assertTrue(clean is WebThreatIntelOutcome.Harmless)
        assertEquals(-30, (clean as WebThreatIntelOutcome.Harmless).trustBonus)
    }

    @Test
    fun `MalwareBazaar ok returns MALWARE 100 with signature and hash_not_found returns Unknown`() {
        val mbHit = """
            {
              "query_status": "ok",
              "data": [{ "signature": "Anatsa", "file_type": "apk" }]
            }
        """.trimIndent()
        val hit = WebThreatIntelClient.parseMalwareBazaarResponse("hash4", mbHit)
        assertTrue(hit is WebThreatIntelOutcome.Malware)
        assertEquals(100, (hit as WebThreatIntelOutcome.Malware).score)
        assertEquals("MalwareBazaar: Anatsa", hit.reason)

        val mbMiss = """{ "query_status": "hash_not_found" }"""
        val miss = WebThreatIntelClient.parseMalwareBazaarResponse("hash5", mbMiss)
        assertTrue(miss is WebThreatIntelOutcome.Unknown)
    }

    @Test
    fun `offline or unconfigured WebThreatIntelClient falls back to Unknown without crashing`() = runTest {
        val client = WebThreatIntelClient(
            cache = null,
            virusTotalApiKey = "",
            malwareBazaarApiKey = ""
        )
        val result = client.lookupBySha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        assertTrue(result is WebThreatIntelOutcome.Unknown)
    }
}
