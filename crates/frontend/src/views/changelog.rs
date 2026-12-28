use crate::components::APP_VERSION;
use dioxus::prelude::*;
use dioxus_i18n::prelude::*;
use dioxus_i18n::t;
use unic_langid::langid;

struct Change {
    version: &'static str,
    date: &'static str,
    items_en: Vec<&'static str>,
    items_fa: Vec<&'static str>,
}

fn get_changelog() -> Vec<Change> {
    vec![
        Change {
            version: "v0.17.1",
            date: "2026-12-28",
            items_en: vec![
                "Added multi-recipient encrypted pastes to the main creation page: select multiple recipient accounts, encrypt the content key independently to each recipient, authorize each recipient independently on download, and list the paste in every recipient's inbox",
                "Added capsule export buttons on paste pages: download the decrypted paste as a portable .mitsu capsule protected by a separate capsule password or save it directly to Mitsuzo Local; v3 capsule payloads/commitments are reused unchanged and v2 pastes get a fresh capsule commitment",
                "Added a multi-recipient envelope storage migration and backend/challenge tests covering per-recipient authorization and isolation of unrelated accounts",
            ],
            items_fa: vec![
                "افزودن Pasteهای رمزنگاری‌شدهٔ چندگیرنده‌ای به صفحهٔ اصلی ساخت: انتخاب چند حساب گیرنده، رمزنگاری مستقل کلید محتوا برای هر گیرنده، احراز هویت مستقل هر گیرنده هنگام دانلود و نمایش Paste در صندوق ورودی همهٔ گیرندگان",
                "افزودن دکمه‌های برون‌ریزی کپسول در صفحهٔ Paste: دانلود Paste رمزگشایی‌شده به‌صورت کپسول قابل حمل .mitsu با رمز عبور جداگانه یا ذخیرهٔ مستقیم در میتسوزو محلی؛ محتوا و تعهد کپسول‌های v3 بدون تغییر استفاده می‌شود و Pasteهای v2 تعهد کپسول تازه دریافت می‌کنند",
                "افزودن مهاجرت ذخیره‌سازی پاکت‌های چندگیرنده‌ای و آزمون‌های backend/challenge برای احراز هویت هر گیرنده و جداسازی حساب‌های نامرتبط",
            ],
        },
        Change {
            version: "v0.17.0",
            date: "2026-12-28",
            items_en: vec![
                "Added the independent `mitsuzo-capsule` crate for `.mitsu` capsules (`MITSUCAP` magic, explicit format version, fixed 32-byte little-endian prefix) separating immutable content descriptors, mutable authenticated keyrings, encrypted metadata, encrypted payload, and fixed final commitments",
                "Implemented algorithm-agile key slots with explicit scheme identifiers for password, X-Wing recipient, and recipient-plus-password protection; multiple recipient slots, public and recipient-private hints, separate keyring authentication, fresh nonces on every authenticated-record update, and rejection of unsupported schemes or extensions",
                "Capsules use random 128-bit content IDs independent of server paste aliases and can add recipients, rewrap password slots, or remove slots without re-encrypting the payload; keyring updates rewrite only the authenticated prefix",
                "Added capsule-backed protocol v3 online pastes and no-reencryption import/export: legacy v2 commitments remain verified in their original context, capsule exports reuse the payload and commitment unchanged, and v3 imports reconstruct the canonical descriptor without re-encrypting content",
                "Added Mitsuzo Local: an installable offline web app with a versioned service-worker precache (WASM, JavaScript, CSS, icons, manifest, static assets), explicit offline-readiness status, local encrypted capsule storage using OPFS with Cache Storage fallback and quota errors, and local capsule creation, opening, tree browsing, extraction, export, and key management",
                "Added offline recipient public-key import/export and offline recipient selection; local operations do not depend on the server and clearly explain that offline capsules cannot enforce server-side expiration, password attempt limits, or burn-after-read policies",
                "Capsule storage never caches plaintext, credentials, or API responses; service-worker caching is restricted to static shell assets and local capsule fallback stores only encrypted capsule sections",
                "Shipped a libmagic definition (`packaging/libmagic/mitsuzo`) with MIME type `application/vnd.mitsuzo.capsule`, `.mitsu` extension, format version, and public header inspection, plus durable capsule/recipient fixtures and tests using the standard `file` command",
                "Improved paste creation progress reporting with real per-block compression status, per-64 KiB encryption chunk counts, per-16 MiB upload chunk counts and bytes sent, and a progress bar that stays visible during uploads",
            ],
            items_fa: vec![
                "افزودن crate مستقل `mitsuzo-capsule` برای کپسول‌های `.mitsu` (جادوی `MITSUCAP`، نسخهٔ صریح قالب و پیشوند ثابت ۳۲ بایتی little-endian) با تفکیک توصیف‌گر تغییرناپذیر محتوا، دسته‌کلید احرازشدهٔ قابل تغییر، فرادادهٔ رمزنگاری‌شده، محتوای رمزنگاری‌شده و تعهد نهایی ثابت",
                "پیاده‌سازی جایگاه‌های کلید الگوریتم‌محور با شناسه‌های صریح برای رمز عبور، گیرندهٔ X-Wing و گیرنده به‌همراه رمز؛ پشتیبانی از چندین گیرنده، راهنمای عمومی و خصوصی گیرنده، احراز هویت جداگانهٔ دسته‌کلید، nonce تازه در هر به‌روزرسانی رکورد احرازشده و رد طرح‌ها یا افزونه‌های پشتیبانی‌نشده",
                "کپسول‌ها از شناسهٔ محتوای تصادفی ۱۲۸ بیتی مستقل از نام مستعار سرور استفاده می‌کنند و می‌توان گیرنده افزود، جایگاه رمز را بازپوشش داد یا جایگاه حذف کرد بدون رمزنگاری مجدد محتوا؛ به‌روزرسانی دسته‌کلید فقط پیشوند احرازشده را بازنویسی می‌کند",
                "افزودن Pasteهای آنلاین نسخهٔ v3 مبتنی بر کپسول و درون‌ریزی/برون‌ریزی بدون رمزنگاری مجدد: تعهدهای قدیمی v2 در بافت اصلی خود بررسی می‌شوند، برون‌ریزی کپسول محتوا و تعهد را بدون تغییر استفاده می‌کند و درون‌ریزی v3 توصیف‌گر استاندارد را بدون رمزنگاری مجدد بازسازی می‌کند",
                "افزودن میتسوزو محلی: برنامهٔ وب نصب‌پذیر آفلاین با پیش‌بارگذاری نسخه‌دار service worker (WASM، جاوااسکریپت، CSS، آیکون‌ها، manifest و دارایی‌های ثابت)، وضعیت صریح آمادگی آفلاین، ذخیره‌سازی محلی رمزنگاری‌شده با OPFS و پشتیبان Cache Storage همراه با خطاهای سهمیه، و ساخت، باز کردن، مرور درخت، استخراج، برون‌ریزی و مدیریت کلید کپسول‌ها",
                "افزودن درون‌ریزی/برون‌ریزی کلید عمومی گیرنده برای انتخاب آفلاین گیرنده؛ عملیات محلی به سرور وابسته نیستند و توضیح می‌دهند کپسول‌های آفلاین نمی‌توانند انقضا، محدودیت تلاش رمز یا حذف پس از خواندن سمت سرور را اعمال کنند",
                "ذخیره‌سازی کپسول هرگز متن ساده، اعتبارنامه‌ها یا پاسخ‌های API را کش نمی‌کند؛ کش service worker فقط به دارایی‌های ثابت پوسته محدود است و پشتیبان محلی فقط بخش‌های رمزنگاری‌شدهٔ کپسول را نگه می‌دارد",
                "ارائهٔ تعریف libmagic (`packaging/libmagic/mitsuzo`) با نوع MIME برابر `application/vnd.mitsuzo.capsule`، پسوند `.mitsu`، نسخهٔ قالب و بازرسی سرصفحهٔ عمومی، همراه با فیکسچرهای پایدار کپسول/گیرنده و آزمون‌هایی با فرمان استاندارد `file`",
                "بهبود نمایش پیشرفت ساخت Paste با وضعیت واقعی فشرده‌سازی برای هر بلوک، شمارش chunkهای ۶۴ KiB رمزنگاری، شمارش chunkهای ۱۶ MiB بارگذاری و بایت‌های ارسال‌شده، و نمایان نگه داشتن نوار پیشرفت هنگام بارگذاری",
            ],
        },
        Change {
            version: "v0.16.2",
            date: "2026-12-28",
            items_en: vec![
                "Fixed Docker image builds by installing clang for the zstd WebAssembly build toolchain",
            ],
            items_fa: vec![
                "رفع خطای ساخت ایمیج Docker با نصب clang برای زنجیره‌ابزار ساخت WebAssembly کتابخانهٔ zstd",
            ],
        },
        Change {
            version: "v0.16.1",
            date: "2026-12-28",
            items_en: vec![
                "Fixed the release regression where Dioxus document head elements evaluated JavaScript through `new Function()`, which the production CSP blocks; title, metadata, and stylesheet injection now use direct DOM APIs",
            ],
            items_fa: vec![
                "رفع رگرسیون نسخهٔ انتشار که در آن اجزای سرصفحهٔ سند Dioxus کد جاوااسکریپت را از طریق `new Function()` اجرا می‌کردند و CSP محیط عملیاتی آن را مسدود می‌کرد؛ عنوان، فراداده و فایل استایل اکنون مستقیماً با APIهای DOM تزریق می‌شوند",
            ],
        },
        Change {
            version: "v0.16.0",
            date: "2026-12-28",
            items_en: vec![
                "All new pastes encrypt metadata client-side: filenames, MIME and content types, directory paths, and bundle manifests are sealed with authenticated encryption under a content-key-derived metadata key; the server stores only delivery, authorization, expiry, size, and storage state",
                "Added encrypted bundles with multiple files and nested directories, independent 8 MiB solid blocks with optional Zstd compression skipped for already-compressed media and archive formats, and authenticated file paths, sizes, BLAKE3 hashes, block indexes, and extents",
                "Added bounded-memory streaming across 8 MiB blocks, 64 KiB content-encryption chunks, and 16 MiB transport chunks, including browser Fetch streams and a v2 end-of-stream commitment that binds paste ID, manifest hash, archive length, and archive hash",
                "Added directory tree browsing, individual file downloads, and whole-bundle export in the browser and CLI (`get --list`, `get --file`, output directories), with explicit protocol v2 framing while legacy pastes remain readable",
                "Split the reusable cryptographic primitives into `mitsuzo-core` and added the platform-independent `mitsuzo-bundle` crate, with expanded core, bundle, and backend regression coverage",
                "Hardened release validation: plaintext output is staged in temporary files until final commitment verification succeeds, no-overwrite semantics are preserved, single-file bundles extract into existing directories, and browser CSP/stream parsing and cancellation cleanup are fixed",
            ],
            items_fa: vec![
                "همهٔ Pasteهای جدید فراداده را در سمت کلاینت رمزنگاری می‌کنند: نام فایل‌ها، نوع MIME و محتوا، مسیر پوشه‌ها و مانیفست بسته‌ها با رمزنگاری احرازشده و کلیدی مشتق‌شده از کلید محتوا مهر می‌شوند؛ سرور فقط وضعیت تحویل، مجوز، انقضا، اندازه و ذخیره‌سازی را نگه می‌دارد",
                "افزودن بسته‌های رمزنگاری‌شده با چندین فایل و پوشه‌های تودرتو، بلوک‌های مستقل ۸ MiB با فشرده‌سازی اختیاری Zstd که برای رسانه‌ها و آرشیوهای از قبل فشرده‌شده انجام نمی‌شود، همراه با مسیر، اندازه، هش BLAKE3، شمارهٔ بلوک و محدودهٔ فایل‌های احرازشده",
                "افزودن استریم با حافظهٔ محدود در بلوک‌های ۸ MiB، chunkهای رمزنگاری محتوای ۶۴ KiB و chunkهای انتقال ۱۶ MiB، شامل جریان‌های Fetch مرورگر و تعهد پایان‌جریان نسخهٔ v2 که شناسهٔ Paste، هش مانیفست، طول آرشیو و هش آرشیو را به هم متصل می‌کند",
                "افزودن مرور درخت پوشه‌ها، دانلود فایل‌های جداگانه و خروجی کل بسته در مرورگر و CLI (`get --list`، `get --file` و پوشهٔ خروجی)، همراه با قالب صریح پروتکل v2 و حفظ خوانایی Pasteهای قدیمی",
                "جدا کردن ابتدایی‌های رمزنگاری قابل استفادهٔ مجدد در `mitsuzo-core` و افزودن crate مستقل از پلتفرم `mitsuzo-bundle`، همراه با گسترش پوشش آزمون‌های core، bundle و backend",
                "سخت‌سازی اعتبارسنجی انتشار: خروجی متن ساده تا تأیید تعهد نهایی در فایل‌های موقت نگه داشته می‌شود، عدم بازنویسی حفظ می‌شود، بسته‌های تک‌فایلی در پوشه‌های موجود استخراج می‌شوند و مشکل CSP مرورگر، تجزیهٔ استریم و پاک‌سازی لغو رفع شد",
            ],
        },
        Change {
            version: "v0.15.11",
            date: "2026-12-28",
            items_en: vec![
                "Existing X-Wing accounts need to verify both keys once on the upgraded server. Open the inbox in the updated web app or run `mitsuzo account login` with the updated CLI. The v0.15.10 CLI can sign in again after that verification.",
                "The updated clients can register X-Wing accounts on v0.15.10 servers.",
                "The password guess limit counts failed checks. The v0.15.10 CLI can download the same paste repeatedly, and the updated CLI uses short-lived tokens for range requests.",
                "New pastes become downloadable when the upload finishes. Back up the database directory before upgrading. The migration preserves existing paste links and moves stored files to internal UUIDs.",
                "The CLI requires a new output file and saves plaintext before requesting burn-after-read deletion.",
            ],
            items_fa: vec![
                "حساب‌های موجود X-Wing باید مالکیت هر دو کلید را یک‌بار در سرور به‌روزشده تأیید کنند. صندوق ورودی را در نسخهٔ جدید برنامهٔ وب باز کنید یا با نسخهٔ جدید CLI دستور `mitsuzo account login` را اجرا کنید. پس از تأیید، ورود با نسخهٔ v0.15.10 ابزار خط فرمان دوباره ممکن است.",
                "نسخه‌های جدید برنامهٔ وب و ابزار خط فرمان می‌توانند حساب X-Wing را در سرورهای v0.15.10 ثبت کنند.",
                "محدودیت حدس رمز عبور فقط تلاش‌های ناموفق را می‌شمارد. نسخهٔ v0.15.10 ابزار خط فرمان می‌تواند یک Paste را چند بار دریافت کند و نسخهٔ جدید برای درخواست‌های محدوده‌ای از توکن‌های کوتاه‌عمر استفاده می‌کند.",
                "دریافت Pasteهای جدید پس از پایان بارگذاری ممکن است. پیش از به‌روزرسانی، از پوشهٔ پایگاه داده نسخهٔ پشتیبان بگیرید. مهاجرت پیوندهای موجود را حفظ می‌کند و فایل‌ها را به شناسه‌های داخلی UUID منتقل می‌کند.",
                "ابزار خط فرمان برای ذخیره به یک فایل خروجی جدید نیاز دارد و پیش از درخواست حذف پس از خواندن، متن رمزگشایی‌شده را ذخیره می‌کند.",
            ],
        },
        Change {
            version: "v0.15.10",
            date: "2026-12-27",
            items_en: vec![
                "Added `mitsuzo benchmark` to measure multi-threaded ChaCha20-Poly1305 and XChaCha20-Poly1305 encryption and decryption throughput with configurable data size, chunk size, and worker count",
                "Added selectable chunk sizes to the browser benchmark to compare cipher throughput across chunk sizes",
            ],
            items_fa: vec![
                "افزودن `mitsuzo benchmark` برای سنجش سرعت رمزگذاری و رمزگشایی چندریسمانی ChaCha20-Poly1305 و XChaCha20-Poly1305 با اندازهٔ داده، اندازهٔ chunk و تعداد worker قابل تنظیم",
                "افزودن اندازه‌های قابل انتخاب chunk به سنجش کارایی مرورگر برای مقایسهٔ سرعت رمزها در اندازه‌های مختلف chunk",
            ],
        },
        Change {
            version: "v0.15.9",
            date: "2026-11-25",
            items_en: vec![
                "Embedded the built frontend in the backend executable, with an optional public/ directory override for self-hosters",
                "Fixed workspace lint inheritance so release CLI builds pass when Cargo warnings are denied",
            ],
            items_fa: vec![
                "جاسازی فرانت‌اند ساخته‌شده در فایل اجرایی backend، همراه با امکان بازنویسی از طریق پوشهٔ public/ برای میزبانی شخصی",
                "اصلاح ارث‌بری تنظیمات lint در workspace تا ساخت نسخهٔ CLI هنگام ممنوع بودن هشدارهای Cargo موفق شود",
            ],
        },
        Change {
            version: "v0.15.8",
            date: "2026-11-25",
            items_en: vec![
                "Replaced X25519 operations with Orion and removed the direct x25519-dalek dependency",
                "Removed direct gloo-timers and Mermaid renderer dependencies; browser timers now use the built-in window API and the workflow diagram is a bundled SVG",
                "Updated URL and SQLx SQLite dependencies to patched releases after dependency security audits",
            ],
            items_fa: vec![
                "جایگزینی عملیات X25519 با Orion و حذف وابستگی مستقیم x25519-dalek",
                "حذف وابستگی‌های مستقیم gloo-timers و Mermaid؛ زمان‌سنج مرورگر اکنون از API داخلی window استفاده می‌کند و نمودار گردش کار به‌صورت SVG همراه برنامه است",
                "به‌روزرسانی URL و وابستگی‌های SQLite در SQLx به نسخه‌های اصلاح‌شده پس از بررسی امنیت وابستگی‌ها",
            ],
        },
        Change {
            version: "v0.15.7",
            date: "2026-11-01",
            items_en: vec![
                "Added versioned BLAKE3 file commitments that bind plaintext chunks, paste identity, length, and metadata; the browser verifies each decrypted chunk before exposing content",
                "Switched Argon2id, HKDF-SHA256, HMAC-SHA256, and SHA-256 hashing to Orion while preserving existing password-derived keys",
                "Hardened AEAD failure cleanup, ciphertext length validation, recipient key binding, and cryptographic regression coverage",
            ],
            items_fa: vec![
                "افزودن تعهد نسخه‌دار BLAKE3 برای فایل که chunkهای متن ساده، شناسهٔ Paste، اندازه و فراداده را به هم پیوند می‌دهد؛ مرورگر پیش از نمایش محتوا، هر chunk رمزگشایی‌شده را بررسی می‌کند",
                "انتقال Argon2id،‏ HKDF-SHA256،‏ HMAC-SHA256 و هش SHA-256 به Orion با حفظ کلیدهای مشتق‌شدهٔ فعلی",
                "سخت‌سازی پاک‌سازی پس از خطای AEAD، اعتبارسنجی طول رمزمتن، اتصال کلید گیرنده به شناسه و پوشش آزمون‌های رمزنگاری",
            ],
        },
        Change {
            version: "v0.15.6",
            date: "2026-11-01",
            items_en: vec![
                "Added retry with backoff for failed upload batches; retries use the same chunk index and can be cancelled",
                "Moved the password-in-link option into the created-paste panel and added a clear security warning",
                "Auto-generated-password pastes now burn after the first successful read, and upload progress no longer shows a progress bar",
                "Improved the created-paste panel colors and readability",
            ],
            items_fa: vec![
                "افزودن تلاش مجدد با تأخیر افزایشی برای batchهای ناموفق آپلود؛ تلاش‌ها از همان شمارهٔ chunk استفاده می‌کنند و قابل لغو هستند",
                "انتقال گزینهٔ قراردادن رمز در پیوند به پنل Paste ساخته‌شده و افزودن هشدار امنیتی روشن",
                "Pasteهای دارای رمز خودکار پس از اولین مشاهدهٔ موفق حذف می‌شوند و مرحلهٔ آپلود نوار پیشرفت ندارد",
                "بهبود رنگ و خوانایی پنل Paste ساخته‌شده",
            ],
        },
        Change {
            version: "v0.15.5",
            date: "2026-11-01",
            items_en: vec![
                "Paste IDs are claimed through the database without replacing active pastes; concurrent duplicate chunk uploads are serialized",
                "File encryption now uploads bounded encrypted batches directly, while paste salt and recipient challenge endpoints are rate-limited",
                "Recipient display names are withheld before proof, and outstanding challenges are capped",
            ],
            items_fa: vec![
                "شناسهٔ Paste از طریق پایگاه‌داده تخصیص می‌یابد و Paste فعال جایگزین نمی‌شود؛ آپلودهای هم‌زمان یک chunk سریال می‌شوند",
                "رمزگذاری فایل اکنون batchهای محدودشده را مستقیم آپلود می‌کند و endpointهای salt و challenge محدودیت نرخ دارند",
                "نام نمایشی گیرنده پیش از اثبات هویت ارسال نمی‌شود و تعداد challengeهای باز محدود است",
            ],
        },
        Change {
            version: "v0.15.4",
            date: "2026-11-01",
            items_en: vec![
                "New account IDs are derived from X-Wing public keys; legacy X25519 accounts can authenticate and migrate with their seed phrase to a new ID",
                "Legacy account IDs cannot receive new recipient pastes; existing legacy pastes remain readable",
                "Removed chunk counts from paste progress and debounced status updates while preserving byte progress and throughput",
                "Updated ctutils, rustls-webpki, webpki-root-certs, and webpki-roots to resolve reported security advisories",
            ],
            items_fa: vec![
                "شناسهٔ حساب‌های جدید از کلید عمومی X-Wing مشتق می‌شود؛ حساب‌های قدیمی X25519 می‌توانند احراز هویت کنند و با عبارت بازیابی به شناسهٔ جدید مهاجرت کنند",
                "شناسه‌های قدیمی نمی‌توانند Paste گیرندهٔ جدید دریافت کنند؛ Pasteهای قدیمی همچنان قابل خواندن هستند",
                "حذف شمارش chunk از پیشرفت Paste و کاهش دفعات به‌روزرسانی متن، با حفظ نمایش بایت و سرعت",
                "به‌روزرسانی ctutils، rustls-webpki، webpki-root-certs و webpki-roots برای رفع هشدارهای امنیتی گزارش‌شده",
            ],
        },
        Change {
            version: "v0.15.3",
            date: "2026-11-01",
            items_en: vec![
                "Made failed-password try-count updates atomic and added per-IP and per-paste throttling",
                "Added report-only content security policy and baseline security headers; pinned GitHub Actions and cached Cargo dependencies in CI",
                "Added stage-specific paste progress with byte counts and throughput, plus cancellation that removes partial uploads",
                "Expanded the browser cipher benchmark to 1 GiB while keeping memory bounded and excluding UI pauses from timings",
                "Moved the Karla and JetBrains Mono font stylesheet links into the document head",
            ],
            items_fa: vec![
                "به‌روزرسانی شمارندهٔ تلاش رمزعبور به‌صورت اتمی و افزودن محدودسازی تلاش ناموفق بر اساس IP و Paste",
                "افزودن سیاست امنیت محتوای گزارش‌محور و سرآیندهای امنیتی پایه؛ تثبیت نسخهٔ GitHub Actions و ذخیرهٔ وابستگی‌های Cargo در CI",
                "افزودن پیشرفت مرحله‌ای Paste همراه با شمارش بایت و سرعت، و امکان لغو که آپلودهای ناقص را حذف می‌کند",
                "گسترش سنجش کارایی رمزهای مرورگر تا ۱ GiB با حافظهٔ محدود و حذف مکث‌های رابط کاربری از زمان‌سنجی",
                "انتقال پیوندهای stylesheet فونت‌های Karla و JetBrains Mono به بخش head سند",
            ],
        },
        Change {
            version: "v0.15.2",
            date: "2026-11-01",
            items_en: vec![
                "Added CLI commands to show, locate, set, and unset the server URL in the user config file",
                "Documented CLI config commands and the precedence of --base-url, MITSUZO_BASE_URL, and config files",
            ],
            items_fa: vec![
                "افزودن فرمان‌های CLI برای نمایش، یافتن مسیر، تنظیم و حذف نشانی سرور در فایل پیکربندی کاربر",
                "مستندسازی فرمان‌های پیکربندی CLI و اولویت گزینهٔ --base-url، متغیر MITSUZO_BASE_URL و فایل‌های پیکربندی",
            ],
        },
        Change {
            version: "v0.15.1",
            date: "2026-10-31",
            items_en: vec![
                "Added a browser benchmark page to compare single-threaded ChaCha20-Poly1305 and XChaCha20-Poly1305 encryption and decryption throughput",
                "Clarified in the security and end-to-end encryption docs that XChaCha20-Poly1305 is the default content cipher and ChaCha20-Poly1305 remains selectable",
            ],
            items_fa: vec![
                "افزودن صفحهٔ سنجش کارایی مرورگر برای مقایسهٔ سرعت رمزگذاری و رمزگشایی تک‌ریسمانی ChaCha20-Poly1305 و XChaCha20-Poly1305",
                "شفاف‌سازی در مستندات امنیت و رمزگذاری سرتاسری: XChaCha20-Poly1305 رمز محتوای پیش‌فرض است و ChaCha20-Poly1305 همچنان قابل انتخاب است",
            ],
        },
        Change {
            version: "v0.15.0",
            date: "2026-10-31",
            items_en: vec![
                "Added X-Wing hybrid key encapsulation (ML-KEM-768 + X25519) for recipient pastes, with ChaCha20-Poly1305 and XChaCha20-Poly1305 content encryption",
                "Account seed phrases now derive an X-Wing decapsulation key; accounts publish its public key through an authenticated registration flow",
                "Added versioned X-Wing paste envelopes and backend storage while preserving decryption of existing X25519 recipient pastes",
                "Updated Orion to 0.18.1, including the fix for the ML-KEM timing advisory",
            ],
            items_fa: vec![
                "افزودن سازوکار کپسوله‌سازی کلید ترکیبی X-Wing (‏ML-KEM-768 + X25519) برای Pasteهای گیرنده، همراه با رمزنگاری محتوای ChaCha20-Poly1305 و XChaCha20-Poly1305",
                "عبارت بازیابی حساب اکنون کلید بازگشایی X-Wing را نیز به‌صورت قطعی مشتق می‌کند؛ حساب‌ها کلید عمومی را از مسیر ثبت احرازشده منتشر می‌کنند",
                "افزودن envelopeهای نسخه‌دار X-Wing و ذخیره‌سازی backend، با حفظ امکان رمزگشایی Pasteهای گیرنده X25519 موجود",
                "به‌روزرسانی Orion به نسخه ۰.۱۸.۱، شامل رفع advisory زمان‌بندی ML-KEM",
            ],
        },
        Change {
            version: "v0.14.0",
            date: "2026-10-31",
            items_en: vec![
                "Added XChaCha20-Poly1305 content encryption as the default for new password and recipient pastes; ChaCha20-Poly1305 remains selectable for compatibility",
                "Versioned paste encryption formats so clients can identify and decrypt existing pastes with the correct algorithm",
                "Fixed upload completion checks for chunked file pastes and added CLI cipher selection",
            ],
            items_fa: vec![
                "افزودن رمزنگاری محتوای XChaCha20-Poly1305 به‌عنوان پیش‌فرض Pasteهای جدیدِ رمزعبوری و گیرنده؛ انتخاب ChaCha20-Poly1305 برای سازگاری همچنان ممکن است",
                "نسخه‌گذاری قالب‌های رمزنگاری Paste تا کلاینت‌ها الگوریتم درست را برای رمزگشایی Pasteهای موجود تشخیص دهند",
                "رفع بررسی تکمیل آپلود فایل‌های chunkشده و افزودن امکان انتخاب رمزنگاری در CLI",
            ],
        },
        Change {
            version: "v0.13.4",
            date: "2026-10-18",
            items_en: vec![
                "Routine dependency updates: async-trait 0.1.92, rand 0.10.3, sha2 0.11.1, log 0.4.34, and zeroize 1.9.1",
            ],
            items_fa: vec![
                "به‌روزرسانی‌های معمول وابستگی‌ها: async-trait 0.1.92، rand 0.10.3، sha2 0.11.1، log 0.4.34 و zeroize 1.9.1",
            ],
        },
        Change {
            version: "v0.13.3",
            date: "2026-10-18",
            items_en: vec![
                "Removed the bundled Sled storage backend and importer; everything is stored in SQLite only",
                "If a legacy Sled database is found at startup, the server now stops with clear guidance: to migrate, first run v0.13.2 (which imports Sled data into SQLite), then upgrade to this version",
            ],
            items_fa: vec![
                "حذف backend ذخیره‌سازی Sled و importer همراه؛ همه‌چیز فقط در SQLite ذخیره می‌شود",
                "اگر هنگام راه‌اندازی پایگاه‌داده قدیمی Sled یافت شود، سرور با راهنمای روشن متوقف می‌شود: برای مهاجرت ابتدا نسخه v0.13.2 را اجرا کنید (که داده‌های Sled را به SQLite منتقل می‌کند) و سپس به این نسخه ارتقا دهید",
            ],
        },
        Change {
            version: "v0.13.2",
            date: "2026-10-18",
            items_en: vec![
                "Restored automatic migration of legacy Sled data into SQLite on startup: existing deployments now import pastes, credentials, recipient envelopes, chunks, accounts, inbox listings, and statistics instead of refusing to start",
                "After a successful, transactional, idempotent import the old Sled directory is archived as `db.sled-migrated`",
                "Updated rustls to 0.23.46 to resolve RUSTSEC-2026-0346 through RUSTSEC-2026-0349",
            ],
            items_fa: vec![
                "بازگرداندن مهاجرت خودکار داده‌های قدیمی Sled به SQLite هنگام راه‌اندازی: استقرارهای موجود اکنون Pasteها، credentialها، envelopeهای گیرنده، chunkها، accountها، inbox و آمار را منتقل می‌کنند و دیگر از راه‌اندازی امتناع نمی‌کنند",
                "پس از مهاجرت موفق، تراکنشی و idempotent، پوشه قدیمی Sled با نام `db.sled-migrated` بایگانی می‌شود",
                "به‌روزرسانی rustls به ۰.۲۳.۴۶ برای رفع RUSTSEC-2026-0346 تا RUSTSEC-2026-0349",
            ],
        },
        Change {
            version: "v0.13.1",
            date: "2026-10-14",
            items_en: vec![
                "Updated quinn-proto to 0.11.18 to resolve five RUSTSEC denial-of-service advisories (RUSTSEC-2026-0338 through RUSTSEC-2026-0342) in the HTTP/3 stack pulled in transitively by the CLI",
                "This clears the failing Rust dependency audit (cargo-audit) in CI",
            ],
            items_fa: vec![
                "به‌روزرسانی quinn-proto به ۰.۱۱.۱۸ برای رفع پنج advisory از نوع denial-of-service (RUSTSEC-2026-0338 تا RUSTSEC-2026-0342) در پشته HTTP/3 که به‌صورت غیرمستقیم توسط CLI کشیده می‌شود",
                "این تغییر بررسی ناموفق audit وابستگی‌های Rust (cargo-audit) در CI را برطرف می‌کند",
            ],
        },
        Change {
            version: "v0.13.0",
            date: "2026-10-14",
            items_en: vec![
                "Replaced the Sled runtime store with SQLite via SeaORM: transactional writes, WAL mode, and one database for paste metadata, credentials, recipient envelopes, chunks, accounts, inbox listings, and statistics",
                "Startup now refuses to run when it finds a legacy Sled database and explains how to migrate first, instead of silently starting with an empty store",
                "Uploads are protected by a per-paste token (X-Upload-Token), and completion requires every chunk to have arrived, so a guessed paste id can no longer inject or corrupt chunks",
                "The client IP used for rate limiting now comes from the socket peer; X-Forwarded-For and X-Real-IP are only trusted when MITSUZO_TRUST_PROXY is enabled",
                "Replaced reflective CORS with an explicit MITSUZO_ALLOWED_ORIGINS allowlist that defaults to same-origin",
                "The rate limiter caps its key set so spoofed identities can no longer grow memory without bound",
                "Added /healthz and /readyz endpoints and graceful shutdown on SIGINT/SIGTERM with a bounded force-exit so the process always stops",
                "Hardened the Docker image: pinned toolchain and CLI versions, a non-root user, and a container healthcheck",
                "Cached static assets with ETags, moved chunk file writes to the blocking pool, and added HTTP integration tests plus cargo-deny to CI",
            ],
            items_fa: vec![
                "جایگزینی ذخیره‌ساز Sled با SQLite به کمک SeaORM: نوشتن تراکنشی، حالت WAL و یک پایگاه‌داده برای متادیتای Paste، credentialها، envelopeهای گیرنده، chunkها، accountها، inbox و آمار",
                "هنگام یافتن پایگاه‌داده قدیمی Sled، اجرای برنامه متوقف می‌شود و راهنمای مهاجرت نمایش داده می‌شود، به‌جای شروع بی‌صدا با ذخیره‌ساز خالی",
                "آپلودها با یک توکن مخصوص هر Paste (X-Upload-Token) محافظت می‌شوند و تکمیل نیازمند رسیدن همه chunkهاست؛ بنابراین شناسه حدس‌زده‌شده نمی‌تواند chunk تزریق یا خراب کند",
                "IP کلاینت برای محدودیت نرخ از peer سوکت گرفته می‌شود و X-Forwarded-For و X-Real-IP تنها با فعال‌بودن MITSUZO_TRUST_PROXY معتبرند",
                "جایگزینی CORS بازتابی با فهرست مجاز صریح MITSUZO_ALLOWED_ORIGINS که به‌صورت پیش‌فرض same-origin است",
                "محدودکننده نرخ مجموعه کلیدهایش را کران‌دار می‌کند تا هویت‌های جعلی نتوانند حافظه را بی‌حد افزایش دهند",
                "افزودن endpointهای /healthz و /readyz و خاموش‌شدن تدریجی روی SIGINT/SIGTERM با خروج اجباری محدود تا فرایند همیشه متوقف شود",
                "سخت‌سازی ایمیج Docker: پین‌کردن نسخه toolchain و CLI، کاربر غیر root و healthcheck کانتینر",
                "کش‌کردن assetهای ایستا با ETag، انتقال نوشتن فایل chunk به blocking pool و افزودن تست‌های یکپارچه HTTP و cargo-deny به CI",
            ],
        },
        Change {
            version: "v0.12.10",
            date: "2026-09-27",
            items_en: vec![
                "Fixed newly-created accounts using a stale in-memory key after registration by reloading the persisted account blob",
                "Logout now removes the encrypted account blob and all account-related in-memory state",
            ],
            items_fa: vec![
                "رفع استفاده از کلید قدیمی در memory پس از ساخت account با بارگذاری دوباره blob ذخیره‌شده",
                "logout اکنون blob رمز‌شده و تمام stateهای مرتبط با account را از حافظه و localStorage حذف می‌کند",
            ],
        },
        Change {
            version: "v0.12.9",
            date: "2026-09-27",
            items_en: vec![
                "Fixed recipient-mode decryption when the sender opens a paste addressed to their own account",
                "Used the recipient public key with the sender's ephemeral private key for the symmetric ECDH path",
            ],
            items_fa: vec![
                "رفع رمزگشایی در حالت گیرنده هنگام بازکردن Paste توسط فرستنده برای account خودش",
                "استفاده از کلید عمومی گیرنده همراه با کلید خصوصی موقت فرستنده در مسیر ECDH متقارن",
            ],
        },
        Change {
            version: "v0.12.8",
            date: "2026-09-27",
            items_en: vec![
                "Added a transactional, idempotent startup import for legacy Sled data into the SeaORM schema",
                "Migrated paste metadata, credentials, recipient envelopes, chunks, accounts, inbox listings, and statistics for storage compatibility",
                "Kept legacy data intact when migration fails so the import can be retried safely",
            ],
            items_fa: vec![
                "افزودن import تراکنشی و idempotent هنگام راه‌اندازی برای انتقال داده‌های قدیمی Sled به schema مبتنی بر SeaORM",
                "انتقال metadata مربوط به Paste، credentialها، envelopeهای گیرنده، chunkها، accountها، inbox و آمار برای سازگاری ذخیره‌سازی",
                "حفظ داده‌های قدیمی در صورت خطای migration تا امکان تلاش مجدد امن وجود داشته باشد",
            ],
        },
        Change {
            version: "v0.12.7",
            date: "2026-09-27",
            items_en: vec![
                "Fixed QR rendering after paste creation by embedding the generated SVG as a browser image",
                "Prevented a client-side DOM reconciliation error from hiding the share result",
            ],
            items_fa: vec![
                "رفع نمایش QR پس از ساخت Paste با قراردادن SVG تولیدشده به‌صورت تصویر در مرورگر",
                "جلوگیری از خطای هماهنگ‌سازی DOM سمت کلاینت که نتیجه اشتراک‌گذاری را مخفی می‌کرد",
            ],
        },
        Change {
            version: "v0.12.6",
            date: "2026-09-27",
            items_en: vec![
                "Added QR codes to generated paste links for fast sharing from a phone or camera",
                "QR codes include the full client-side link, including auto-generated password fragments",
                "Added localized QR labels and kept the share result responsive on small screens",
            ],
            items_fa: vec![
                "افزودن کد QR به لینک Pasteهای ساخته‌شده برای اشتراک‌گذاری سریع با موبایل یا دوربین",
                "کد QR شامل لینک کامل سمت کلاینت، از جمله fragment رمزهای خودکار، است",
                "افزودن برچسب‌های فارسی و انگلیسی برای QR و واکنش‌گرا کردن نتیجه اشتراک‌گذاری در نمایشگرهای کوچک",
            ],
        },
        Change {
            version: "v0.12.5",
            date: "2026-09-27",
            items_en: vec![
                "Sharpened the homepage and README around Mitsuzo's core promise: send it once and keep the plaintext yours",
                "Added a clearer 30-second usage flow, server-visibility table, and practical sharing use cases",
                "Improved English and Persian hero copy plus search and social descriptions",
            ],
            items_fa: vec![
                "بازنویسی صفحه اصلی و README حول پیام اصلی Mitsuzo: یک‌بار بفرستید و متن اصلی برای خودتان بماند",
                "افزودن روند استفاده ۳۰ ثانیه‌ای، جدول دید سرور و کاربردهای واقعی اشتراک‌گذاری",
                "بهبود متن hero انگلیسی و فارسی و توضیحات جست‌وجو و شبکه‌های اجتماعی",
            ],
        },
        Change {
            version: "v0.12.4",
            date: "2026-09-27",
            items_en: vec![
                "Upgraded SeaORM and SeaORM Migration to 2.0.3",
                "Upgraded Orion to 0.18 and migrated the ChaCha20-Poly1305 API without changing the ciphertext format",
                "Refreshed Dependabot dependencies and patched vulnerable transitive crates",
                "Made the Rust dependency audit report successfully in GitHub Actions",
            ],
            items_fa: vec![
                "ارتقای SeaORM و SeaORM Migration به نسخه ۲.۰.۳",
                "ارتقای Orion به نسخه ۰.۱۸ و مهاجرت API رمزنگاری ChaCha20-Poly1305 بدون تغییر فرمت ciphertext",
                "به‌روزرسانی وابستگی‌های Dependabot و رفع آسیب‌پذیری‌های وابستگی‌های غیرمستقیم",
                "اصلاح گزارش‌دهی audit وابستگی‌های Rust در GitHub Actions",
            ],
        },
        Change {
            version: "v0.12.3",
            date: "2026-09-27",
            items_en: vec![
                "Added a verified CLI installer at /install.sh with platform detection and SHA-256 checksum validation",
                "Added a public installer endpoint so the live demo can provide the CLI directly",
                "Documented one-command CLI installation and remote-server configuration",
                "CLI releases now target Linux x86_64/ARM64, macOS Apple Silicon, and Windows x86_64/ARM64",
            ],
            items_fa: vec![
                "افزودن installer تأییدشده CLI در /install.sh با تشخیص پلتفرم و اعتبارسنجی checksum با SHA-256",
                "افزودن endpoint عمومی installer تا دمو بتواند CLI را مستقیماً ارائه کند",
                "مستندسازی نصب یک‌دستوری CLI و پیکربندی سرور راه دور",
                "انتشار CLI برای Linux x86_64/ARM64، macOS Apple Silicon و Windows x86_64/ARM64",
            ],
        },
        Change {
            version: "v0.12.2",
            date: "2026-09-27",
            items_en: vec![
                "Fixed SeaORM startup runtime nesting so the migrated storage layer initializes reliably in the backend",
                "Published the v0.12.2 Docker and CLI release artifacts",
            ],
            items_fa: vec![
                "رفع تو در تو شدن runtime در زمان راه‌اندازی SeaORM تا لایه ذخیره‌سازی مهاجرت‌یافته به‌صورت پایدار در backend راه‌اندازی شود",
                "انتشار artifactهای Docker و CLI برای نسخه v0.12.2",
            ],
        },
        Change {
            version: "v0.12.1",
            date: "2026-09-27",
            items_en: vec![
                "Added a separate rate limit for upload chunks to reduce bandwidth and storage abuse on public demo deployments",
                "Bumped the workspace version to v0.12.1 and published the release",
            ],
            items_fa: vec![
                "افزودن محدودیت نرخ جداگانه برای تکه‌های آپلود جهت کاهش سوءاستفاده از پهنای باند و فضای ذخیره‌سازی در دموهای عمومی",
                "ارتقای نسخه workspace به v0.12.1 و انتشار release",
            ],
        },
        Change {
            version: "v0.10.1",
            date: "2026-08",
            items_en: vec![
                "Fixed all Clippy warnings (denied as errors): account key material and the sender's ephemeral key are now named structs instead of nested tuples, and redundant Signal re-bindings were removed",
                "Fixed the CLI release workflow: the `cli` crate now ships a binary named `mitsuzo`, and the workflow builds and publishes it under its actual artifact name",
            ],
            items_fa: vec![
                "رفع تمام هشدارهای Clippy (سطح deny): کلیدهای حساب و کلید موقت فرستنده به جای تاپل‌های تو در تو به ساختارهای نام‌گذاری‌شده تبدیل شدند و بازتعریف‌های اضافیِ Signal حذف شد",
                "رفع workflow انتشار CLI: کِرِیت `cli` اکنون باینری به نام `mitsuzo` تولید می‌کند و workflow آن را با نام اصلیِ خروجی می‌سازد و منتشر می‌کند",
            ],
        },
        Change {
            version: "v0.10.0",
            date: "2026-08",
            items_en: vec![
                "User accounts: a BIP39 seed phrase deterministically derives an X25519 key pair — the private key is password-wrapped and kept only on your device (browser localStorage or ~/.config/mitsuzo/account.enc), while the server stores only the public key and display name",
                "Paste-to-user (recipient mode): pastes are encrypted to an account's public key, sealing the content key with X25519 ECDH; by symmetry both the recipient and the sender (via the retained ephemeral key) can decrypt",
                "Challenge-based authentication: single-use X25519 challenges (60s TTL) replace password-derived hashes for login, inbox access, name changes, and fetching recipient-mode pastes (X-Account-Proof)",
                "Account profile pages and a per-account inbox listing recipient-mode pastes addressed to you",
                "GET /api/paste/{id}/salt now advertises the auth mode explicitly (Password | Recipient) instead of requiring clients to infer it",
            ],
            items_fa: vec![
                "حساب‌های کاربری: عبارت بازیابی BIP39 به‌صورت قطعی یک جفت‌کلید X25519 مشتق می‌کند — کلید خصوصی با رمز حساب کپسوله شده و فقط روی دستگاه شما نگهداری می‌شود (localStorage مرورگر یا ~/.config/mitsuzo/account.enc)، در حالی که سرور فقط کلید عمومی و نام نمایشی را ذخیره می‌کند",
                "ارسال به کاربر (حالت گیرنده): Pasteها با کلید عمومی حساب رمزنگاری می‌شوند و کلید محتوا با X25519 ECDH مهر می‌شود؛ به دلیل تقارن، هم گیرنده و هم فرستنده (با کلید موقت) می‌توانند رمزگشایی کنند",
                "احراز هویت مبتنی بر چالش: چالش‌های یک‌بارمصرف X25519 (TTL ۶۰ ثانیه) جایگزین هش‌های مشتق‌شده از رمز عبور برای ورود، صندوق ورودی، تغییر نام و دریافت Pasteهای حالت گیرنده (X-Account-Proof) شده‌اند",
                "صفحات پروفایل حساب و صندوق ورودی مخصوص هر حساب که Pasteهای حالت گیرنده ارسال‌شده به شما را فهرست می‌کند",
                "GET /api/paste/{id}/salt اکنون حالت احراز هویت را صریحاً اعلام می‌کند (Password | Recipient) به جای اینکه کلاینت‌ها مجبور به حدس زدن آن باشند",
            ],
        },
        Change {
            version: "v0.9.2",
            date: "2026-08",
            items_en: vec![
                "All paste metadata now requires the password: /salt returns only the Argon2id salt (needed to derive the validation key), while the wrapped content key, nonce, chunk/file info, and try count travel in the metadata frame (length-prefixed GetPasteHeader) of the authenticated /data response, together with the ciphertext",
                "Fixed wrong-password attempts not decrementing the try count and not counting toward the failure stats: the client short-circuited before contacting the server, so failed attempts were never recorded",
                "Failed attempts now answer 401 with the remaining try count and TTL in the body, so the UI stays in sync with the server's try-count enforcement",
                "Web UI and `cli passwd` obtain the metadata/wrapped key from the data frame; changing the password still never re-encrypts the ciphertext",
            ],
            items_fa: vec![
                "تمام متادیتای Paste اکنون به رمز عبور نیاز دارد: /salt فقط salt (فرایند Argon2id) را برمی‌گرداند — که برای مشتق کردن کلید اعتبارسنجی لازم است — در حالی که کلید محتوای کپسوله‌شده، nonce، اطلاعات تکه/فایل و تعداد تلاش در فریم متادیتا (GetPasteHeader با پیشوند طول) پاسخ احرازهویت‌شده /data و همراه با ciphertext ارسال می‌شوند",
                "رفع مشکل کاهش نیافتن تعداد تلاش و شمارش نشدن آمار شکست در رمز عبورهای اشتباه: کلاینت قبل از تماس با سرور متوقف می‌شد و تلاش‌های ناموفق هرگز ثبت نمی‌شدند",
                "تلاش‌های ناموفق اکنون با ۴۰۱ و بدنه‌ای شامل تعداد تلاش و TTL باقی‌مانده پاسخ می‌دهند تا رابط کاربری با اجرای تعداد تلاش در سمت سرور هماهنگ بماند",
                "رابط کاربری و `cli passwd` متادیتا/کلید کپسوله‌شده را از فریم داده دریافت می‌کنند؛ تغییر رمز همچنان هرگز ciphertext را دوباره رمزگذاری نمی‌کند",
            ],
        },
        Change {
            version: "v0.9.1",
            date: "2026-08",
            items_en: vec![
                "Fixed Docker builds: removed the dev-only web proxy from Dioxus.toml, which newer dioxus-cli releases rejected",
                "Default BASE_URL now points to the local backend (http://localhost:3030) for same-origin development without the proxy",
            ],
            items_fa: vec![
                "رفع بیلد داکر: حذف پروکسی مخصوص توسعه از Dioxus.toml که نسخه‌های جدیدتر dioxus-cli آن را رد می‌کردند",
                "مقدار پیش‌فرض BASE_URL اکنون به بک‌اند محلی (http://localhost:3030) اشاره می‌کند تا توسعه بدون پروکسی و با آدرس نسبی امکان‌پذیر باشد",
            ],
        },
        Change {
            version: "v0.9.0",
            date: "2026-08",
            items_en: vec![
                "Envelope encryption: pastes are encrypted with a random per-paste content key, wrapped with the password-derived key (Argon2id + HKDF)",
                "Changeable password: re-wraps only the content key — paste data is never re-encrypted or re-uploaded",
                "New 'Change password' section in the web UI after decryption, and a `cli passwd <id>` subcommand",
                "New POST /api/paste/{id}/password endpoint with old-password authentication, try-count enforcement, and rate limiting",
                "Legacy pastes created before this version still decrypt via the old direct derived-key path",
                "Burn-after-read receipts are now derived from the content key, so they stay valid across password changes",
                "How It Works page, workflow diagram, and README updated to document the new key hierarchy",
                "New /docs page consolidating How It Works with a security model spec, API reference, and self-hosting guide",
            ],
            items_fa: vec![
                "رمزگذاری پاکتی: داده‌ها با یک کلید محتوای تصادفی مخصوص هر Paste رمزگذاری می‌شوند که با کلید مشتق‌شده از رمز عبور (Argon2id + HKDF) کپسوله می‌شود",
                "تغییر رمز عبور: فقط کلید محتوا دوباره کپسوله می‌شود — داده‌های Paste هرگز رمزگذاری یا بارگذاری مجدد نمی‌شوند",
                "بخش جدید «تغییر رمز عبور» در رابط کاربری پس از رمزگشایی و زیرفرمان `cli passwd <id>` در CLI",
                "ان‌پوینت جدید POST /api/paste/{id}/password با احرازهویت رمز قدیمی، اجرای تعداد تلاش و محدودیت نرخ",
                "Pasteهای قدیمیِ ساخته‌شده قبل از این نسخه همچنان از مسیر مستقیم مشتق کلید رمزگشایی می‌شوند",
                "رسید حذف پس از مشاهده اکنون از کلید محتوا مشتق می‌شود و با تغییر رمز عبور معتبر می‌ماند",
                "به‌روزرسانی صفحه نحوه کارکرد، نمودار جریان کار و README برای مستندسازی سلسله‌مراتب جدید کلیدها",
                "صفحه جدید /docs شامل نحوه کارکرد به‌همراه مستندات مدل امنیتی، مرجع API و راهنمای اجرای اختصاصی",
            ],
        },
        Change {
            version: "v0.8.0",
            date: "2026-08",
            items_en: vec![
                "Live demo runtime: run with `MITSUZO_DEMO_MODE=1` to cap pastes at a 1-minute TTL and a 5 MB max size",
                "Limits are configurable via `MITSUZO_MAX_TTL_SECONDS` and `MITSUZO_MAX_FILE_SIZE_BYTES`",
                "Show a 'Live demo' badge and a limit notice in the frontend",
                "Server now truly enforces the maximum TTL and paste size during upload",
            ],
            items_fa: vec![
                "رانتایم دموی زنده: با `MITSUZO_DEMO_MODE=1` عمر پیست‌ها به ۱ دقیقه و حداکثر اندازه به ۵ مگابایت محدود می‌شود",
                "محدودیت‌ها از طریق `MITSUZO_MAX_TTL_SECONDS` و `MITSUZO_MAX_FILE_SIZE_BYTES` قابل تنظیم‌اند",
                "نمایش نشان «دمو زنده» و اطلاع‌رسانی محدودیت‌ها در رابط کاربری",
                "اجرای واقعی محدودیت حداکثر TTL و اندازه پیست توسط سرور هنگام بارگذاری",
            ],
        },
        Change {
            version: "v0.7.5",
            date: "2026-08",
            items_en: vec!["Upgraded Dioxus to 0.7.10 to match the dx CLI"],
            items_fa: vec!["ارتقای Dioxus به نسخه 0.7.10 برای هماهنگی با dx CLI"],
        },
        Change {
            version: "v0.7.4",
            date: "2026-08",
            items_en: vec![
                "Fixed a deadlock in expired-paste cleanup that could freeze the server and stop it accepting connections",
            ],
            items_fa: vec![
                "رفع بن‌بست در پاک‌سازی پیست‌های منقضی‌شده که می‌توانست سرور را قفل کرده و پذیرش اتصال را متوقف کند",
            ],
        },
        Change {
            version: "v0.7.3",
            date: "2026-08",
            items_en: vec![
                "Removed signal handling and graceful shutdown — the shutdown watchdog thread could exit the process silently with no log and no container restart, leaving the app dead without a trace. Server now simply runs until stopped.",
            ],
            items_fa: vec![
                "حذف مدیریت سیگنال و خاموش‌شدن تدریجی — ترد واک‌داگ می‌توانست فرایند را بدون هیچ لاگ و بدون ری‌استارت کانتینر بی‌صدا متوقف کند و برنامه را بدون هیچ اثری از کار بیندازد. سرور اکنون به سادگی اجرا می‌شود تا زمانی که متوقف شود.",
            ],
        },
        Change {
            version: "v0.7.2",
            date: "2026-08",
            items_en: vec![
                "Success popup notification when copying to clipboard — green toast shown on every copy action",
            ],
            items_fa: vec!["اعلان موفقیت هنگام کپی در کلیپ‌بورد — نمایش پیام سبز در هر عملیات کپی"],
        },
        Change {
            version: "v0.7.1",
            date: "2026-08",
            items_en: vec![
                "ETag support with If-None-Match/304 responses for index.html and robots.txt",
                "Reliable graceful shutdown: signals caught on a dedicated thread, bounded DB flush, and a watchdog that force-exits within Docker's grace period",
            ],
            items_fa: vec![
                "پشتیبانی ETag با پاسخ‌های If-None-Match/304 برای index.html و robots.txt",
                "خاموش‌شدن تدریجی مطمئن: دریافت سیگنال‌ها در یک ترد جدا، محدودسازی زمان flush دیتابیس و واک‌داگ برای خروج اجباری در محدوده‌ی مهلت Docker",
            ],
        },
        Change {
            version: "v0.7.0",
            date: "2026-07",
            items_en: vec![
                "Refactored complex tuple types into named structs across the entire codebase",
                "Replaced unsafe unwrap() calls with proper error handling via eyre/color-eyre",
                "Added graceful shutdown with Sled DB flush on SIGTERM and Ctrl+C",
                "Fixed race condition in paste cleanup with a dedicated deletion mutex",
                "Removed duplicate code — merged serve_index/fallback_to_index, replaced compute_total_size with get_plaintext_size",
                "Mobile home page: preset buttons now stack vertically on small screens using grid layout",
                "Styled checkboxes to match the dark \"Warm Vault\" theme",
                "Added GitHub issue and PR templates",
            ],
            items_fa: vec![
                "بازنویسی نوع‌های تاپل پیچیده به ساختارهای نام‌گذاری‌شده در سراسر کدبیس",
                "جایگزینی فراخوانی‌های ناایمن unwrap() با مدیریت خطای مناسب با eyre/color-eyre",
                "افزودن خاموش‌شدن تدریجی با Sled DB flush در SIGTERM و Ctrl+C",
                "رفع شرط رقابتی در پاک‌سازی Paste با استفاده از قفل حذف",
                "حذف کد تکراری — ادغام serve_index/fallback_to_index و جایگزینی compute_total_size با get_plaintext_size",
                "صفحه اصلی موبایل: دکمه‌های پیش‌انتخاب با استفاده از grid به صورت عمودی در صفحه‌های کوچک",
                "استایل چک‌باکس‌ها مطابق با تم تیره «Warm Vault»",
                "افزودن قالب‌های issue و PR در گیت‌هاب",
            ],
        },
        Change {
            version: "v0.6.1",
            date: "2026-07",
            items_en: vec!["Burn receipt uses HKDF-SHA256 instead of HMAC + SHA256 double-hash"],
            items_fa: vec!["رسید حذف از HKDF-SHA256 به جای HMAC + SHA256 استفاده می‌کند"],
        },
        Change {
            version: "v0.6.0",
            date: "2026-07",
            items_en: vec![
                "Burn-after-read mode — paste auto-deletes after first successful decryption",
                "Cryptographic burn receipt (HMAC-SHA256 + SHA256) verifies client decrypted content",
                "Rate limiting on paste creation (10/minute per IP) to prevent spam",
                "Drag-and-drop file upload across the entire form area",
                "TTL preset buttons (5min, 1hr, 12hr) with custom fallback",
                "Try-count preset buttons (1, 5, 25, 100) with custom fallback",
                "Burn-after-read support in CLI with --burn-after-read flag",
            ],
            items_fa: vec![
                "حالت حذف پس از مشاهده — Paste پس از اولین رمزگشایی موفق حذف می‌شود",
                "رسید رمزنگاری (HMAC-SHA256 + SHA256) رمزگشایی محتوا را اثبات می‌کند",
                "محدودیت نرخ در ایجاد Paste (۱۰ بار در دقیقه به ازای هر IP)",
                "آپلود فایل با کشیدن و رها کردن در کل فرم",
                "دکمه‌های پیش‌انتخاب TTL (۵ دقیقه، ۱ ساعت، ۱۲ ساعت) با گزینه دلخواه",
                "دکمه‌های پیش‌انتخاب تعداد تلاش (۱، ۵، ۲۵، ۱۰۰) با گزینه دلخواه",
                "پشتیبانی از حذف پس از مشاهده در CLI با پرچم --burn-after-read",
            ],
        },
        Change {
            version: "v0.5.0",
            date: "2026-07",
            items_en: vec![
                "Chunked upload with resume support — split ciphertext into 16MB chunks",
                "Parallel upload (8 concurrent chunks) with retry and exponential backoff",
                "Parallel download via HTTP Range requests with retry",
                "Parallel encryption/decryption across all CPU cores",
                "New /data endpoint for raw ciphertext download with Range support",
                "Separate /chunks and /complete endpoints for resumable uploads",
                "CLI progress bars with percentage, ETA, and human-readable sizes",
                "Colored CLI output with spinners and status indicators",
                "Backward-incompatible: old monolithic POST endpoint replaced",
            ],
            items_fa: vec![
                "آپلود تکه‌تکه با قابلیت ادامه — تقسیم متن رمزگذاری‌شده به تکه‌های ۱۶MB",
                "آپلود موازی (۸ تکه هم‌زمان) با تلاش مجدد و پشتیبان نمایی",
                "دانلود موازی با درخواست‌های HTTP Range و تلاش مجدد",
                "رمزگذاری/رمزگشایی موازی روی همه هسته‌های CPU",
                "ان‌پوینت جدید /data برای دانلود خام ciphertext با پشتیبانی Range",
                "ان‌پوینت‌های مجزا /chunks و /complete برای آپلود قابل ادامه",
                "نوار پیشرفت در CLI با درصد، زمان تخمینی و اندازه‌های قابل خواندن",
                "خروجی رنگی CLI با اسپینر و نشانگر وضعیت",
                "شکستن سازگاری با نسخه‌های قبلی — ان‌پوینت قدیمی POST حذف شد",
            ],
        },
        Change {
            version: "v0.4.0",
            date: "2026-07",
            items_en: vec![
                "Complete visual overhaul — \"Warm Vault\" dark theme with amber accent palette",
                "Custom scrollbar, text selection, and focus ring styling across the entire UI",
                "Typography: Karla (UI) + JetBrains Mono (code) via Google Fonts",
                "Sticky navbar with backdrop blur, active page indicator underline, hover transitions",
                "Redesigned cards, inputs, buttons with consistent border and transition system",
                "All E2E encryption list items now properly use i18n translations (EN/FA)",
                "Fixed Persian translations: self-destruct description now says تلاش instead of بازدید",
                "Animated page transitions (fade-in) and slide-in popup notifications",
                "Navbar active route highlighting with animated underline indicator",
            ],
            items_fa: vec![
                "بازطراحی کامل ظاهری — تم تیره «Warm Vault» با پالت کهربایی",
                "استایل اختصاصی اسکرول‌بار، انتخاب متن، و حلقه فوکوس در سراسر رابط کاربری",
                "تایپوگرافی: Karla (رابط کاربری) + JetBrains Mono (کد) از Google Fonts",
                "نوار ناوبری چسبنده با افکت محو، نشانگر صفحه فعال، transition هاور",
                "بازطراحی کارت‌ها، ورودی‌ها، دکمه‌ها با سیستم حاشیه و transition یکپارچه",
                "تمام آیتم‌های لیست رمزگذاری E2E اکنون از ترجمه i18n استفاده می‌کنند",
                "رفع ترجمه فارسی توضیحات خودمخرب — تغییر «بازدید» به «تلاش»",
                "انیمیشن انتقال صفحه (fade-in) و اعلان پاپ‌آپ با slide-in",
                "نشانگر مسیر فعال در ناوبری با خط زیر متحرک",
            ],
        },
        Change {
            version: "v0.3.8",
            date: "2026-07",
            items_en: vec![
                "Preview support for text/*, application/json, video/*, audio/*, application/pdf",
                "Disable download (preview-only) checkbox for file uploads",
                "Fix profile warning — moved [profile.release] to workspace root",
            ],
            items_fa: vec![
                "پشتیبانی از پیش‌نمایش text/*, application/json, video/*, audio/*, application/pdf",
                "چک‌باکس غیرفعال کردن دانلود (فقط پیش‌نمایش) برای آپلود فایل",
                "رفع اخطار پروفایل — انتقال [profile.release] به ریشه ورک‌اسپیس",
            ],
        },
        Change {
            version: "v0.3.7",
            date: "2026-07",
            items_en: vec!["Catppuccin Mocha theme — new color palette across the entire UI"],
            items_fa: vec!["تم Catppuccin Mocha — پالت رنگی جدید در سراسر رابط کاربری"],
        },
        Change {
            version: "v0.3.6",
            date: "2026-07",
            items_en: vec![
                "Native Rust mermaid renderer (mermaid-rs-renderer) — pre-rendered SVG, no JS runtime",
                "WASM binary ~90% smaller (profile opts, debug stripping, wasm-opt)",
                "HKDF-based key derivation documented in How It Works page",
                "Language preference saved to localStorage and restored on reload",
                "EN/FA toggle buttons replace dropdown for one-click language switching",
                "Persian translation for stats labels, download, author, and GitHub",
                "GitHub link in footer, Download link in navbar",
                "Localized \"Leave empty for auto-generated password\" hint",
            ],
            items_fa: vec![
                "رندر بومی Mermaid با Rust — SVG پیش‌ساخته در زمان کامپایل، بدون JS در زمان اجرا",
                "بهینه‌سازی WASM با کاهش ~۹۰٪ حجم",
                "مستندسازی کلید مشتق‌شده با HKDF در صفحه نحوه کارکرد",
                "ذخیره زبان انتخاب‌شده در localStorage و بازیابی در بارگذاری بعدی",
                "دکمه‌های EN/FA برای تغییر زبان یک‌کلیکی",
                "ترجمه فارسی برچسب‌های آمار، دانلود، نویسنده و گیت‌هاب",
                "لینک گیت‌هاب در فوتر، لینک دانلود در نوار ناوبری",
                "راهنمای ترجمه‌شده «برای رمز عبور خودکار خالی بگذارید»",
            ],
        },
        Change {
            version: "v0.3.0",
            date: "2026-07",
            items_en: vec![
                "Zero-copy: framed protocol eliminates bitcode wrapping of large blobs",
                "Chunked encryption/decryption writes directly to buffer, no per-chunk allocation",
                "Streaming server responses — paste content streamed from disk without full memory load",
                "Progress bars for encryption and decryption with async yielding (no UI freeze)",
                "Client-side file size check against 1GB limit before processing",
                "Chunked file reading from JS File API — only 64KB in WASM at a time",
                "Added Persian i18n for progress and decryption messages",
            ],
            items_fa: vec![
                "بازنویسی با کپی صفر: پروتکل فریم‌بندی شده و حذف بیت‌کد از داده‌های حجیم",
                "رمزگذاری/رمزگشایی تکه‌تکه با نوشتن مستقیم در بافر، بدون تخصیص موقت",
                "پاسخ استریمینگ سرور — محتوای Paste مستقیماً از دیسک استریم می‌شود",
                "نوار پیشرفت برای رمزگذاری و رمزگشایی با تاخیرهای ناهمزمان (بدون هنگ کردن رابط)",
                "بررسی حجم فایل در سمت کاربر قبل از پردازش",
                "خواندن تکه‌تکه فایل از API فایل جاوااسکریپت — فقط 64KB در WASM در هر لحظه",
                "افزودن ترجمه فارسی برای پیام‌های پیشرفت و رمزگشایی",
            ],
        },
        Change {
            version: "v0.2.0",
            date: "2025-06",
            items_en: vec![
                "Key separation: derive encryption and validation keys independently from Argon2id",
                "HMAC-SHA256 for password validation instead of plain SHA-256",
                "Chunk-based encryption (64KB chunks) to reduce browser memory usage for large files",
                "Constant-time password hash comparison to prevent timing attacks",
                "Auto-generated random password when password field is left empty",
                "URL hash (#password) support for one-click paste sharing",
                "Hamburger navigation menu on mobile devices",
                "Switched ChaCha20Poly1305 implementation to the orion crate",
            ],
            items_fa: vec![
                "جداسازی کلیدها: استخراج مستقل کلید رمزگذاری و اعتبارسنجی از Argon2id",
                "استفاده از HMAC-SHA256 به جای SHA-256 ساده برای اعتبارسنجی رمز عبور",
                "رمزگذاری تکه‌تکه (64KB) برای کاهش مصرف حافظه مرورگر در فایل‌های حجیم",
                "مقایسه هش رمز عبور با زمان ثابت برای جلوگیری از حملات timing",
                "تولید خودکار رمز عبور تصادفی در صورت خالی گذاشتن فیلد رمز",
                "پشتیبانی از هش (#password) در URL برای اشتراک‌گذاری یک‌کلیکی Paste",
                "منوی همبرگری برای ناوبری در دستگاه‌های همراه",
                "مهاجرت پیاده‌سازی ChaCha20Poly1305 به کتابخانه orion",
            ],
        },
        Change {
            version: "v0.1.2",
            date: "2025-05",
            items_en: vec![
                "Add changelog page",
                "Strip Unicode bidi isolate characters from paste IDs",
                "Fix double % in upload/download progress display",
                "Replace native file input with localized \"Choose file\" button",
                "Fix Persian translation - keep technical terms in English",
            ],
            items_fa: vec![
                "افزودن صفحه تغییرات",
                "حذف کاراکترهای مخفی Unicode bidi از شناسه‌های Paste",
                "رفع نمایش درصد دوتایی در نوار پیشرفت بارگذاری/دانلود",
                "جایگزینی دکمه فایل محلی با دکمه «انتخاب فایل» ترجمه‌شده",
                "رفع ترجمه فارسی - حفظ اصطلاحات فنی به انگلیسی",
            ],
        },
        Change {
            version: "v0.1.1",
            date: "2025-05",
            items_en: vec!["Fix WASM panic when XHR callbacks modify Dioxus Signals"],
            items_fa: vec!["رفع خطای WASM هنگام تغییر Signalهای Dioxus توسط XHR callbackها"],
        },
    ]
}

#[component]
pub fn changelog_section() -> Element {
    let i18n = i18n();
    let is_fa = i18n.language() == langid!("fa-IR");
    let changelog = get_changelog();
    let current_version = APP_VERSION;

    rsx! {
        section {
            class: "mb-8 p-6 bg-surface rounded-lg",
            h2 {
                class: "text-2xl font-bold mb-4 text-accent",
                {t!("changelog-title")}
            }
            {changelog.into_iter().map(|entry| {
                let is_current = entry.version == current_version;
                let version = entry.version.to_string();
                let date = entry.date.to_string();
                let items = if is_fa { entry.items_fa.clone() } else { entry.items_en.clone() };
                let card_class = if is_current {
                    "mb-4 p-4 bg-bg rounded-lg ring-2 ring-accent".to_string()
                } else {
                    "mb-4 p-4 bg-bg rounded-lg".to_string()
                };
                rsx! {
                    div {
                        class: "{card_class}",
                        div {
                            class: "flex items-center justify-between mb-3",
                            h3 {
                                class: "text-lg font-bold text-text",
                                "{version}"
                            }
                            span {
                                class: "text-sm text-muted",
                                "{date}"
                            }
                        }
                        if is_current {
                            span {
                                class: "inline-block mb-3 px-2 py-0.5 text-xs font-semibold bg-accent text-bg rounded",
                                {t!("changelog-current")}
                            }
                        }
                        ul {
                            class: "list-disc list-inside text-text-secondary space-y-1",
                            for item in items {
                                li { "{item}" }
                            }
                        }
                    }
                }
            })}
        }
    }
}
