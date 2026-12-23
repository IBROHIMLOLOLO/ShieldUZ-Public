package uz.shielduz.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.shielduz.guard.data.remote.SupabaseRepository

class SupabaseAuthHelperTest {

    @Test
    fun `isJwtKey detects standard 3-segment JWT and rejects publishable keys`() {
        assertTrue(SupabaseRepository.isJwtKey("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.signature"))
        assertFalse(SupabaseRepository.isJwtKey("sb_publishable_abc123_xyz"))
        assertFalse(SupabaseRepository.isJwtKey("eyJonlyonepart"))
        assertFalse(SupabaseRepository.isJwtKey(""))
    }

    @Test
    fun `parseErrorReason extracts message, hint, and error_description cleanly`() {
        val withHint = """{"code":"PGRST301","message":"Invalid API key","hint":"Double check apikey header"}"""
        assertEquals(
            "Invalid API key — Double check apikey header",
            SupabaseRepository.parseErrorReason(withHint)
        )

        val oauthErr = """{"error":"invalid_grant","error_description":"Token expired"}"""
        assertEquals("Token expired", SupabaseRepository.parseErrorReason(oauthErr))

        assertEquals("Unauthorized", SupabaseRepository.parseErrorReason("Unauthorized"))
        assertEquals("", SupabaseRepository.parseErrorReason("   "))
    }
}
