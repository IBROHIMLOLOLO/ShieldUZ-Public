package uz.shielduz.guard.util

import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

object DateTimeUtils {

    private val shortDateFormatter = DateTimeFormatter.ofPattern("dd.MM.yyyy HH:mm", Locale.US)
    private val dateOnlyFormatter = DateTimeFormatter.ofPattern("dd.MM.yyyy", Locale.US)

    fun nowIsoUtc(): String = Instant.now().toString()

    /**
     * Parses Supabase/PostgREST timestamps safely, handling `Z`, `+00:00`,
     * `+05:00`, fractional seconds, and space-separated Postgres timestamps.
     */
    fun parseInstant(raw: String?): Instant? {
        val cleaned = raw?.trim().orEmpty()
        if (cleaned.isEmpty()) return null

        val normalized = if (cleaned.contains(' ') && !cleaned.contains('T')) {
            cleaned.replaceFirst(' ', 'T')
        } else {
            cleaned
        }

        return runCatching { Instant.parse(normalized) }.getOrNull()
            ?: runCatching { OffsetDateTime.parse(normalized).toInstant() }.getOrNull()
            ?: runCatching {
                // Postgres sometimes outputs "+00" instead of "+00:00"
                val fixed = normalized.replace(Regex("([+-]\\d{2})$"), "$1:00")
                OffsetDateTime.parse(fixed).toInstant()
            }.getOrNull()
    }

    /**
     * Strictly returns true only when timestamp parses cleanly and is in the future.
     */
    fun isAfterNow(paidUntilIso: String?, now: Instant = Instant.now()): Boolean {
        val expiry = parseInstant(paidUntilIso) ?: return false
        return expiry.isAfter(now)
    }

    /**
     * Returns true when timestamp is null/unparseable or at/before [now].
     */
    fun isExpired(paidUntilIso: String?, now: Instant = Instant.now()): Boolean {
        val expiry = parseInstant(paidUntilIso) ?: return true
        return !expiry.isAfter(now)
    }

    fun formatLocalDateTime(rawIso: String?): String {
        val instant = parseInstant(rawIso) ?: return "—"
        return shortDateFormatter.format(instant.atZone(ZoneId.systemDefault()))
    }

    fun formatLocalDate(rawIso: String?): String {
        val instant = parseInstant(rawIso) ?: return "—"
        return dateOnlyFormatter.format(instant.atZone(ZoneId.systemDefault()))
    }

    fun formatRelativeUz(rawIso: String?, now: Instant = Instant.now()): String {
        val instant = parseInstant(rawIso) ?: return "—"
        val diffSeconds = (now.epochSecond - instant.epochSecond).coerceAtLeast(0)
        return when {
            diffSeconds < 60 -> "Hozirgina"
            diffSeconds < 3600 -> "${diffSeconds / 60} daqiqa oldin"
            diffSeconds < 86_400 -> "${diffSeconds / 3600} soat oldin"
            diffSeconds < 172_800 -> "Kecha"
            else -> formatLocalDateTime(rawIso)
        }
    }
}
