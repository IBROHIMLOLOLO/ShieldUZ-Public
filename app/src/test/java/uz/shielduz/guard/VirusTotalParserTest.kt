package uz.shielduz.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.shielduz.guard.data.model.RiskLevel
import uz.shielduz.guard.data.model.VirusTotalOutcome
import uz.shielduz.guard.data.remote.VirusTotalClient

class VirusTotalParserTest {

    @Test
    fun `parseReport classifies malicious APK as high risk`() {
        val json = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": {
                    "malicious": 14,
                    "suspicious": 2,
                    "harmless": 0,
                    "undetected": 56
                  },
                  "popular_threat_classification": {
                    "suggested_threat_label": "trojan.androidos/banker"
                  }
                }
              }
            }
        """.trimIndent()

        val result = VirusTotalClient.parseReport("abc123", json)
        assertTrue(result is VirusTotalOutcome.Analyzed)
        val analyzed = result as VirusTotalOutcome.Analyzed
        assertEquals(14, analyzed.malicious)
        assertEquals(2, analyzed.suspicious)
        assertEquals(72, analyzed.totalEngines)
        assertEquals("trojan.androidos/banker", analyzed.threatLabel)
        assertEquals(RiskLevel.HIGH, analyzed.riskLevel)
        assertEquals("malicious", analyzed.status)
    }

    @Test
    fun `parseReport classifies clean APK as safe`() {
        val json = """
            {
              "data": {
                "attributes": {
                  "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 4,
                    "undetected": 65
                  }
                }
              }
            }
        """.trimIndent()

        val result = VirusTotalClient.parseReport("clean123", json)
        assertTrue(result is VirusTotalOutcome.Analyzed)
        val analyzed = result as VirusTotalOutcome.Analyzed
        assertEquals(RiskLevel.SAFE, analyzed.riskLevel)
        assertEquals("safe", analyzed.status)
        assertEquals(69, analyzed.totalEngines)
    }

    @Test
    fun `classifyRisk flags malicious gte 1 or suspicious gte 2 as HIGH`() {
        assertEquals(RiskLevel.SAFE, VirusTotalClient.classifyRisk(0, 0, null))
        assertEquals(RiskLevel.MEDIUM, VirusTotalClient.classifyRisk(0, 1, null))
        assertEquals(RiskLevel.HIGH, VirusTotalClient.classifyRisk(0, 2, null))
        assertEquals(RiskLevel.HIGH, VirusTotalClient.classifyRisk(1, 0, null))
        assertEquals(RiskLevel.HIGH, VirusTotalClient.classifyRisk(3, 0, "trojan.spyware"))
    }
}
