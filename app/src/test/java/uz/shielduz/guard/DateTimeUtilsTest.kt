package uz.shielduz.guard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uz.shielduz.guard.util.DateTimeUtils
import java.time.Instant

class DateTimeUtilsTest {

    @Test
    fun `parseInstant supports ISO Z, offset, and postgres space formats`() {
        assertNotNull(DateTimeUtils.parseInstant("2027-01-15T12:30:00Z"))
        assertNotNull(DateTimeUtils.parseInstant("2027-01-15T12:30:00.123456+00:00"))
        assertNotNull(DateTimeUtils.parseInstant("2027-01-15 12:30:00+00"))
        assertNull(DateTimeUtils.parseInstant(""))
        assertNull(DateTimeUtils.parseInstant(null))
    }

    @Test
    fun `isExpired and isAfterNow compare strictly against current instant`() {
        val now = Instant.parse("2026-12-22T10:00:00Z")
        assertTrue(DateTimeUtils.isExpired("2026-12-22T09:59:59Z", now))
        assertTrue(DateTimeUtils.isExpired("2026-12-22T10:00:00Z", now))
        assertFalse(DateTimeUtils.isExpired("2026-12-22T10:00:01Z", now))
        assertTrue(DateTimeUtils.isExpired(null, now))
        assertFalse(DateTimeUtils.isAfterNow(null, now))
        assertTrue(DateTimeUtils.isAfterNow("2026-12-22T10:00:01Z", now))
    }

    @Test
    fun `formatRelativeUz produces readable Uzbek strings`() {
        val now = Instant.parse("2026-12-22T10:00:00Z")
        assertEquals("Hozirgina", DateTimeUtils.formatRelativeUz("2026-12-22T09:59:30Z", now))
        assertEquals("15 daqiqa oldin", DateTimeUtils.formatRelativeUz("2026-12-22T09:45:00Z", now))
        assertEquals("3 soat oldin", DateTimeUtils.formatRelativeUz("2026-12-22T07:00:00Z", now))
        assertEquals("Kecha", DateTimeUtils.formatRelativeUz("2026-12-21T08:00:00Z", now))
    }
}
