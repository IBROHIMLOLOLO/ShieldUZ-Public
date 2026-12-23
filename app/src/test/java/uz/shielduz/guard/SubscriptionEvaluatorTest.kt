package uz.shielduz.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.shielduz.guard.data.model.SubscriptionEvaluator
import uz.shielduz.guard.data.model.UserRecord
import java.time.Instant

class SubscriptionEvaluatorTest {

    private val now = Instant.parse("2026-12-22T10:00:00Z")
    private val future = "2027-01-22T10:00:00Z"
    private val past = "2026-12-01T10:00:00Z"

    @Test
    fun `owner, admin, and owner_unlimited are always active`() {
        assertTrue(SubscriptionEvaluator.isSubscriptionActive("owner", "free", null, now))
        assertTrue(SubscriptionEvaluator.isSubscriptionActive("admin", "free", past, now))
        assertTrue(SubscriptionEvaluator.isSubscriptionActive("user", "owner_unlimited", null, now))
        assertTrue(SubscriptionEvaluator.isOwnerOrAdminUnlimited("owner", "free"))
        assertTrue(SubscriptionEvaluator.isOwnerOrAdminUnlimited("admin", null))
        assertTrue(SubscriptionEvaluator.isOwnerOrAdminUnlimited("user", "owner_unlimited"))
    }

    @Test
    fun `tarifTitleUz maps all plans and roles accurately`() {
        assertEquals("Owner Ultimate · ∞ Cheksiz", SubscriptionEvaluator.tarifTitleUz("owner", "free"))
        assertEquals("Owner Ultimate · ∞ Cheksiz", SubscriptionEvaluator.tarifTitleUz("admin", "pro"))
        assertEquals("Owner Ultimate · ∞ Cheksiz", SubscriptionEvaluator.tarifTitleUz("user", "owner_unlimited"))
        assertEquals("Oila tarifi · 5 qurilma", SubscriptionEvaluator.tarifTitleUz("user", "oila"))
        assertEquals("Pro tarifi · 1 qurilma", SubscriptionEvaluator.tarifTitleUz("user", "pro"))
        assertEquals("Pro tarifi · 1 qurilma", SubscriptionEvaluator.tarifTitleUz("user", "yearly_pro"))
        assertEquals("Bepul tarif (Himoya faol emas)", SubscriptionEvaluator.tarifTitleUz("user", "free"))
        assertEquals("Bepul tarif (Himoya faol emas)", SubscriptionEvaluator.tarifTitleUz("user", null))
    }

    @Test
    fun `UserRecord effectiveExpiry supports paid_until, subscription_expires_at, and expires_at`() {
        assertEquals(future, UserRecord(chatId = 1L, paidUntil = future, expiresAt = past).effectiveExpiry)
        assertEquals(future, UserRecord(chatId = 1L, subscriptionExpiresAt = future, expiresAt = past).effectiveExpiry)
        assertEquals(future, UserRecord(chatId = 1L, expiresAt = future).effectiveExpiry)
        assertEquals(null, UserRecord(chatId = 1L).effectiveExpiry)
    }

    @Test
    fun `paid plans require plan not free and expiry in future`() {
        assertTrue(SubscriptionEvaluator.isSubscriptionActive("user", "pro", future, now))
        assertTrue(SubscriptionEvaluator.isSubscriptionActive("user", "oila", future, now))
        assertTrue(SubscriptionEvaluator.isSubscriptionActive("user", "yearly_pro", future, now))

        assertFalse(SubscriptionEvaluator.isSubscriptionActive("user", "free", future, now))
        assertFalse(SubscriptionEvaluator.isSubscriptionActive("user", "pro", past, now))
        assertFalse(SubscriptionEvaluator.isSubscriptionActive("user", "pro", null, now))
        assertFalse(SubscriptionEvaluator.isSubscriptionActive("user", null, future, now))
    }

    @Test
    fun `maintenance mode blocks only regular user role, not team roles`() {
        assertTrue(SubscriptionEvaluator.isMaintenanceBlocked("user", maintenanceMode = true))
        assertTrue(SubscriptionEvaluator.isMaintenanceBlocked(null, maintenanceMode = true))
        assertFalse(SubscriptionEvaluator.isMaintenanceBlocked("user", maintenanceMode = false))

        assertFalse(SubscriptionEvaluator.isMaintenanceBlocked("owner", maintenanceMode = true))
        assertFalse(SubscriptionEvaluator.isMaintenanceBlocked("admin", maintenanceMode = true))
        assertFalse(SubscriptionEvaluator.isMaintenanceBlocked("manager", maintenanceMode = true))
    }
}
