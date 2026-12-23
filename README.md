# ShieldUZ Guard (Android)

**ShieldUZ Guard** — Kotlin va Jetpack Compose asosida yaratilgan rasmiy Android ilovasi. U ShieldUZ Supabase bazasi (`users`, `devices`, `app_settings`, `scans`) bilan to‘liq mos ravishda ishlaydi.

## Live Supabase sxemasi

- `users`: `chat_id` (bigint PK), `username`, `full_name`, `paid_until` (timestamptz), `role` (`owner` | `admin` | `manager` | `user`), `plan` (`free` | `pro` | `oila` | `yearly_pro` | `owner_unlimited`), `login`, `phone`
- `devices`: `id` (uuid PK), `user_id` (bigint → `users.chat_id`), `pairing_code` (text unique), `device_name`, `status` (`pending` | `connected`), `last_seen_at`
- `app_settings`: `id = 1` (single row), `price_pro`, `price_family`, `price_yearly`, `apk_url`, `maintenance_mode`
- `scans`: server-only jadval (RLS bloklasa, natijalar mahalliy `ScanHistoryStore` keshiga xatosiz saqlanadi)

## Asosiy qoidalar

- **Ulash:** `devices.pairing_code` (`status = 'pending'`) topilgach `status = 'connected'`, `device_name = Build.MODEL`, `last_seen_at = now()` qilib yangilanadi va `chat_id` (`devices.user_id`) `EncryptedSharedPreferences` da saqlanadi.
- **Obuna & Owner nazorati:**
  - `role == 'owner'` yoki `plan == 'owner_unlimited'` bo‘lsa himoya doimo faol: `"Himoya faol · ∞ Cheksiz (Owner Ultimate)"`.
  - Aks holda `plan != 'free'` va `paid_until > now()` tekshiriladi. Muddat tugagan bo‘lsa himoya pauzaga tushadi va `"Obuna muddati tugagan — Mini App orqali uzaytiring"` ko‘rsatiladi.
- **Texnik ishlar (`app_settings.maintenance_mode`):**
  - `maintenance_mode == true` va `role == 'user'` bo‘lsa sariq banner (`"Texnik ishlar olib borilmoqda"`) chiqadi va bulutli tekshiruvlar pauzaga qo‘yiladi.
  - Jamoa rollari (`owner`, `admin`, `manager`) to‘liq kirish huquqini saqlab qoladi.

## GitHub Actions orqali APK yig‘ish

Repo **Settings → Secrets and variables → Actions** bo‘limiga qo‘shing:

- `SUPABASE_URL`
- `SUPABASE_ANON_KEY`
- `VIRUSTOTAL_API_KEY`

Ixtiyoriy (imzolangan `release` APK uchun): `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`.

Workflow: `.github/workflows/build-apk.yml` — `testDebugUnitTest` + `assembleRelease` (yoki keystore bo‘lmasa `assembleDebug`) bajarib, `ShieldUZ-Guard.apk` artifactini yuklaydi.
