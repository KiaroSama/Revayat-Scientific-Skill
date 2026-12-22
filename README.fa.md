<div dir="rtl">

<div align="center">

<a href="docs/brand/Logo.png"><img src="docs/brand/Logo.png" width="240" alt="Revayat Scientific"></a>

# روایت علمی — Revayat Scientific

**ترجمهٔ علمی از هر زبان به فارسی، همراه با منبع ویرایش‌پذیر، حفظ اجزای سند و PDF بررسی‌شده.**

[![CI](https://kiarosama.github.io/Revayat-Scientific-Skill/ci.svg)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/ci.yml)
[![Linux function coverage](https://kiarosama.github.io/Revayat-Scientific-Skill/coverage.svg)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/ci.yml)
[![Gitleaks](https://img.shields.io/github/actions/workflow/status/KiaroSama/Revayat-Scientific-Skill/gitleaks.yml?branch=main&event=push&label=Gitleaks&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/gitleaks.yml)
[![License](https://img.shields.io/github/license/KiaroSama/Revayat-Scientific-Skill?label=license&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/LICENSE)
[![Latest release](https://img.shields.io/github/v/release/KiaroSama/Revayat-Scientific-Skill?sort=date&label=Version&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/releases/latest)
[![Rust](https://img.shields.io/badge/Rust-1.100.1-8250df?logo=rust&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/rust-toolchain.toml)
[![Supported platforms](https://img.shields.io/badge/Windows%20%26%20Linux-x64%20%7C%20arm64-0369a1?label=platforms&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/release.yml)
[![Plugin formats](https://img.shields.io/badge/Plugins-multi--host-0284c7?style=flat-square)](docs/installation.md)
[![Vazirmatn](https://img.shields.io/badge/Font-Vazirmatn%20v33.003-087f63?style=flat-square)](skills/revayat-scientific/references/pdf-output.md)
[![Six-stage multi-agent workflow](https://img.shields.io/badge/Workflow-6--stage%20multi--agent-d97706?style=flat-square)](skills/revayat-scientific/references/multi-agent-workflow.md)
[![CPU and OpenCL](https://img.shields.io/badge/compute-CPU%20%7C%20OpenCL-14666a?label=compute&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/docs/architecture.md)
[![Signed packages](https://img.shields.io/github/actions/workflow/status/KiaroSama/Revayat-Scientific-Skill/release.yml?branch=main&label=signing&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/actions/workflows/release.yml)
[![Repo size](https://img.shields.io/github/repo-size/KiaroSama/Revayat-Scientific-Skill?label=size&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/tree/main)
[![Persian documentation](https://img.shields.io/badge/docs-EN%20%7C%20FA-0969da?label=docs&style=flat-square)](https://github.com/KiaroSama/Revayat-Scientific-Skill/blob/main/README.fa.md)
[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a?style=flat-square)](README.md#donate)

[English](README.md) · [فارسی](README.fa.md) · [مشخصات مهارت](skills/revayat-scientific/SKILL.md) · [گردش‌کار شش‌مرحله‌ای](skills/revayat-scientific/references/multi-agent-workflow.md) · [برش شکل‌های مقاله](skills/revayat-scientific/references/layout-and-images.md#crop-figures-from-pdf-pages)

</div>

روایت یک اسکیل ایجنت و یک برنامهٔ بومی Rust است. ترجمه و بازبینی علمی را مدل همان ایجنت انجام می‌دهد؛ برنامه، یکپارچگی فایل‌ها، اصطلاحات، تصاویر، حروف‌چینی و تحویل را بررسی می‌کند. Codex، Claude Code، Cursor، Kiro، Cline، Hermes، OpenCode، Antigravity و میزبان‌های پشتیبان `SKILL.md` قابل استفاده‌اند.

## تفاوت با ترجمهٔ عمومی

| قابلیت | رفتار |
| --- | --- |
| وفاداری علمی | ثبت ادعاها، عدم قطعیت، نفی، کمیت‌ها، فرمول‌ها، تصاویر و ارجاع‌ها پیش از ترجمه. |
| اصطلاحات یکدست | واژه‌نامهٔ TSV محلی، محل وقوع اصطلاح و سطح ثابت `journal` یا `system-docs`. |
| تایپوگرافی فارسی | ترتیب منطقی یونیکد، بندهای راست‌به‌چپ و جداسازی کامل عبارت‌های چپ‌به‌راست. |
| پردازش بومی سند | بررسی و ویرایش بخش پشتیبانی‌شدهٔ DOCX/OPC و PDF با کنترل اجزای دست‌نخورده. |
| تصویر و ابعاد صفحه | حفظ اثر اصلی، اندازهٔ صفحه، پیکسل‌ها، نسبت تصویر و تراکم برش. |
| تحویل قابل بررسی | بررسی منبع، فونت، صفحه، ترتیب استخراج متن و خروجی واقعی رندر. |
| بازیابی تغییرات | آماده‌سازی همهٔ مقصدها، نگهداری نسخهٔ قبلی و حفظ شواهد بازیابی در شکست حل‌نشده. |

## نصب

برای ساخت از منبع، [Rust](https://rustup.rs/) را نصب کنید؛ نسخهٔ دقیق در `rust-toolchain.toml` ثبت شده است.

<div dir="ltr">

```console
git clone --branch main https://github.com/KiaroSama/Revayat-Scientific-Skill.git
cd Revayat-Scientific-Skill
cargo build --locked --release -p revayat-scientific --bin revayat-scientific
cargo run --locked --release --bin revayat-scientific -- install --agent codex
```

</div>

گزینهٔ `--agent all` میزبان‌های شناسایی‌شده، `--scope project --path <directory>` پروژه و `--dest <directory>` مقصد سفارشی را انتخاب می‌کند. جایگزینی با `--force` فقط برای نصب دارای هویت روشن روایت مجاز است. همهٔ مقصدها پیش از فعال‌سازی آماده می‌شوند و نسخهٔ قبلی در `skill-backups` می‌ماند. [جزئیات نصب](docs/installation.md).

برای نصب آماده، [بستهٔ امضاشدهٔ متناسب با سیستم خود](https://github.com/KiaroSama/Revayat-Scientific-Skill/releases/latest) را بگیرید. در پوشهٔ `bin` فقط یک برنامه هست. نام آن در ویندوز `revayat-scientific.exe` و در لینوکس `revayat-scientific` است.

پوشه‌های راهنما و منابع را کنار برنامه نگه دارید. برای ساخت PDF به موتور صفحه‌آرایی سازگار هم نیاز دارید. [راهنمای نصب و ارتقا](docs/installation.md) روش بررسی امضا و نگهداری نسخهٔ پشتیبان را توضیح می‌دهد.

برای نصب در محیط‌های مختلف از [راهنمای نصب](docs/installation.md) استفاده کنید. این راهنما مسیرهای Hermes، OpenCode، Gemini، Pi، Kimi، Muse و Devin را هم توضیح می‌دهد.

- **Claude Code** (`.claude-plugin/`):

<div dir="ltr">

```text
/plugin marketplace add KiaroSama/Revayat-Scientific-Skill
/plugin install revayat-scientific@revayat-scientific-skill
```

</div>

- **OpenAI Codex** (`.codex-plugin/` و `.agents/plugins/marketplace.json`):

<div dir="ltr">

```console
codex plugin marketplace add KiaroSama/Revayat-Scientific-Skill
codex plugin add revayat-scientific@revayat-scientific-skill
```

</div>

- **VS Code / GitHub Copilot و استاندارد Agent Plugins 1.0.0** (`plugin.json`): گزینهٔ `chat.plugins.enabled` را روشن کنید، دستور **Chat: Install Plugin From Source** را اجرا کنید و نشانی `https://github.com/KiaroSama/Revayat-Scientific-Skill` را بدهید.
- **Cursor** (`.cursor-plugin/`): از Cursor Marketplace یا مسیر **Settings > Rules > Add Rule > Remote Rule (Github)** با شناسهٔ `KiaroSama/Revayat-Scientific-Skill` اضافه کنید.
- **Google Antigravity** (`.antigravity-plugin/plugin.json`): مستقیم از همین مخزن در مدیر پلاگین یا CLI آنتی‌گراویتی نصب کنید.

پلاگین سه فرمان `/translate-paper`، `/revayat-scientific-resume` و `/revayat-scientific-qa` را می‌دهد. در Codex از `$revayat-scientific` استفاده کنید. نصب پلاگین از سورس به ساخت برنامه یا دریافت خروجی CI همان سیستم‌عامل نیاز دارد.

## استفاده

گزینهٔ پردازش را پیش از نام فرمان بگذارید. حالت پیش‌فرض برای تصاویر بزرگ و سازگار از OpenCL استفاده می‌کند و اگر پردازندهٔ گرافیکی در دسترس نباشد، دلیل بازگشت به CPU را می‌گوید. در حالت `cpu` ابزار سراغ OpenCL نمی‌رود و شتاب سخت‌افزاری مرورگر را خاموش می‌کند. مدل ترجمه را محیط میزبان انتخاب می‌کند.

```console
revayat-scientific --compute cpu figures --check figure.png
revayat-scientific --compute gpu figures --check figure.png
```

در ریپو، پیش از فرمان‌ها `cargo run --locked --release --bin revayat-scientific --` بگذارید. در اسکیل نصب‌شده از `bin/revayat-scientific` و در Windows از `bin/revayat-scientific.exe` استفاده کنید.

<div dir="ltr">

```console
revayat-scientific doctor
revayat-scientific fonts --offline job/fonts
revayat-scientific term-brief job/source.txt --terms job/terms.tsv --language en
revayat-scientific lint job/doc.tex --level journal --terms job/terms.tsv --manifest job/manifest.txt --strict
revayat-scientific build job/doc.tex --out delivery/article.pdf --engine tex --level journal --verify
revayat-scientific text-order delivery/article.pdf --source job/doc.tex
revayat-scientific docx --help
revayat-scientific pdf --help
```

</div>

‏⁧قلم پیش‌فرض فارسی برای HTML/PDF، زی‌لاتک و متن فارسی در DOCX، وزیرمتن نسخهٔ `33.003` با رقم‌های لاتین و مجوز `SIL OFL 1.1` است. فایل‌های [معمولی](crates/revayat-scientific/assets/fonts/Vazirmatn-Regular.ttf)، [ضخیم](crates/revayat-scientific/assets/fonts/Vazirmatn-Bold.ttf) و [مجوز](crates/revayat-scientific/assets/fonts/OFL.txt) در مخزن هستند و بخشی از برنامهٔ اجرایی Rust به‌شمار می‌روند. فرمان `revayat-scientific fonts --offline <dir>` این فایل‌ها را بدون نیاز به اینترنت استخراج می‌کند. در DOCX فقط نام قلم ثبت می‌شود؛ برای نمایش درست سند، هر دو فایل قلم را روی سیستمی که سند را باز می‌کند نصب کنید.⁩

گزینهٔ `--engine weasyprint` خودِ موتور اختیاری WeasyPrint را داخل image ایزولهٔ اسناد اجرا می‌کند. آداپتر Rust منابع مجاز را بررسی و آماده می‌کند و همان quota محدود خروجی و پاک‌سازی مالکانهٔ TeX را به کار می‌گیرد. WeasyPrint و وابستگی‌های Python آن بسته‌های خارجی داخل image هستند؛ ابزارهای معمول نصب‌شده به Python میزبان نیاز ندارند. تست‌های امنیت ویندوز یک فایل ثابت برای import کردن ماژول‌های CPython واقعی نگه می‌دارند و عملیات اصلی آن تست در Rust پیاده شده است. برای ورودی TeX باید فایل هم‌نام `.html` موجود باشد. کشف خودکار به ترتیب TeX، Chromium و WeasyPrint انجام می‌شود و هویت موتورها مستقل است.

برای دیدن راهنمای هر فرمان، بعد از نام آن `-h` یا `--help` بنویسید. مثلاً `revayat-scientific run-check --help` گزینه‌های محدودیت زمان را نشان می‌دهد. برای دیدن راهنمای برنامه‌ای دیگر از `revayat-scientific run-check -- PROGRAM --help` استفاده کنید.

منابع، واژه‌نامه، تصاویر و گزارش ترجمه را بیرون از اسکیل نگه دارید. برای تقسیم ترجمه بین ایجنت‌های بیشتر رضایت بگیرید. زبان منبع، مخاطب، سطح اصطلاحات و نتیجهٔ واقعی بررسی‌ها را ثبت کنید.

| ابزار اختیاری | کاربرد لازم |
| --- | --- |
| Chrome/Chromium/Edge با sandbox فعال | رندر HTML با مشتری بومی DevTools |
| WeasyPrint در image ایزولهٔ اسناد | اجرای موتور WeasyPrint و رندر HTML هنگام نبود Chromium |
| Docker یا Podman با محدودیت مؤثر | ساخت ایزولهٔ TeX؛ XeLaTeX میزبان جایگزین این مرز نیست |
| Poppler | بررسی متن، فونت و رستر PDF |
| Tesseract و دادهٔ زبان | OCR اختیاری |
| LibreOffice Writer | رندر مستقل DOCX در CI علمی |

## بدون پوسته

مخزن یا آرشیو `.skill` را به ایجنت بدهید و از او بخواهید نه گام اجرایی [راهنمای مهارت](skills/revayat-scientific/SKILL.md) را دنبال کند. ابزارهای فایل برای ترجمه و ثبت واژه‌نامه کافی‌اند. بررسی‌های اجرایی به برنامهٔ بومی و ابزارهای معرفی‌شده نیاز دارند. بررسی انجام‌نشده را موفق اعلام نکنید.

## معماری

### شش مرحلهٔ ترجمه و بازبینی

گام‌های ۱ تا ۴ برای آماده‌سازی منبع و فایل‌های جانبی‌اند. گام ۵ مرحله‌های ۱ تا ۲ را پوشش می‌دهد و گام‌های ۶ تا ۹ به مرحله‌های ۳ تا ۶ اختصاص دارند. پیش از واگذاری کار به ایجنت‌های دیگر، رضایت کاربر را بگیرید.

۱. مترجم متن را با واژه‌نامهٔ مشترک ترجمه می‌کند و بخش‌های مبهم را مشخص می‌کند.
۲. صفحه‌آرا متن، جدول‌ها، فرمول‌ها و شکل‌های اصلی را با قلم وزیرمتن می‌چیند.
۳. بازبین مستقل ترجمه را با اصل مقاله می‌سنجد و جمله‌های نامأنوس را جداگانه باز می‌خواند.
۴. ویراستار اصلاحات را در فایل اصلی اعمال می‌کند و دلیل هر تغییر را ثبت می‌کند.
۵. بازبین فایل، PDF یا سند نهایی را باز می‌کند و قلم، پیوندها و ترتیب خواندن متن را می‌آزماید.
۶. بازبین نهایی فقط همان نسخه‌ای را تأیید می‌کند که بررسی کرده است.

برای کار گروهی، [راهنمای نقش‌ها](skills/revayat-scientific/references/multi-agent-workflow.md) و [تقسیم فصل‌ها](skills/revayat-scientific/references/parallel-work.md) را بخوانید. در اجرای تک‌نفره، بازخوانی خود مترجم جداگانه ثبت می‌شود.

## آنچه صادقانه باید گفت

بررسی مکانیکی، صحت علمی، همهٔ نمایشگرها، همهٔ افزونه‌های PDF/OOXML یا ایمنی هسته را تضمین نمی‌کند. ساختار پشتیبانی‌نشده، رمزدار یا امضاشده ممکن است پیش از تبدیل رد شود. قفل و اثرانگشت بعضی رقابت‌ها را تشخیص می‌دهند؛ تراکنش پوشه قابل بازیابی است و اتمیک سراسری نیست. شکست یا نبود پیش‌نیاز مهار باید مرحلهٔ اجباری CI را ناموفق کند.

## مستندات

- [نصب و بسته‌بندی بومی](docs/installation.md)
- [معماری](docs/architecture.md)
- [یکپارچگی نصب](docs/installation-integrity.md)
- [تست امنیت](docs/security-testing.md)
- [راهنمای نه گام اجرایی](skills/revayat-scientific/SKILL.md)
- [خروجی PDF](skills/revayat-scientific/references/pdf-output.md)
- [DOCX](skills/revayat-scientific/references/docx.md) و [پردازش PDF](skills/revayat-scientific/references/pdf-processing.md)

## توسعه

### بررسی‌های محلی نگه‌دارندگان

<div dir="ltr">

```console
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked -p revayat-scientific --test distribution_package -- host_guides_describe_one_executable --test-threads=1
```

</div>

### بررسی در محیط میزبانی‌شده

مجموعهٔ کامل آزمون‌ها، سنجش پوشش، آزمون‌های کارایی و ساخت نسخهٔ انتشار را در محیط میزبانی‌شدهٔ CI اجرا کنید.

پس از هر بار ارسال تغییرات، گردش CI را برای همان نسخه با شناسهٔ کامل نسخهٔ پایه اجرا کنید. اسکن Gitleaks برای همهٔ شاخه‌ها و تگ‌ها خودکار است. پوشش توابع در مجموع آزمون‌های لینوکس باید بیش از ۸۵ درصد باشد. [راهنمای توسعه](docs/development.md)

<div dir="ltr">

```console
cargo build --locked --workspace --all-targets
cargo build --locked --release --workspace --bins
cargo run --locked --bin revayat-test-runner -- --tier portable --profile debug --output execution/portable-debug.json --timeout 1800
cargo run --locked --bin revayat-test-runner -- --tier portable --profile release --output execution/portable-release.json --timeout 1800
cargo run --locked --bin revayat-scientific -- migration-check
cargo run --locked --bin revayat-scientific -- validate
cargo run --locked --release --bin revayat-scientific -- package
```

</div>

فرمان‌های runner به اطلاعات اجرای GitHub Actions و تطابق SHA با checkout نیاز دارند؛ این‌ها فرمان‌های نوشته‌شدهٔ CI هستند، نه دستور پذیرش محلی. موارد مجهز و قرارداد جمع‌بندی 8 دامنهٔ اجرا در [تست امنیت](docs/security-testing.md) آمده‌اند. جمع‌آورندهٔ بومی harnessهای واقعی Windows و موارد worker ایزولهٔ Linux را پس از احراز پیش‌نیازها اجرا می‌کند. [اجرای مبنای ثبت‌شده](docs/development.md#recorded-hosted-baseline) گزارش bootstrap و دیگر فهرست‌های تو‌در‌تو را دارد. مقدار `final_parity_verified=false` در گزارش‌ها حفظ می‌شود؛ اجرای موفق و تطبیق ساختاری، برابری معنایی کامل assertionها را اثبات نمی‌کنند.

نگاشت مهاجرت 583 شناسهٔ تست عمومی قبلی را نگه می‌دارد؛ فهرست‌های جداگانه نیز 37 بررسی بالادستی و 41 سناریوی مستقل امنیتی را ثبت می‌کنند. این تعدادها و counterpartهای ثبت‌شدهٔ Rust، **برابری assertionها یا اجرای واقعی را اثبات نمی‌کنند**. مرحله‌های bootstrap ویندوز، check/helperهای هم‌پوشان و caseهای مستقل oracle رجیستری به شاهد رفتاری و بومی جدا نیاز دارند؛ استفادهٔ پیاده‌سازی قبلی از زبان دیگر مجوز حذف این تعهدها نیست.

قرارداد CI شامل buildهای debug/release و تست portable روی Linux و Windows، اجرای مجهز علمی برای موارد اجباری ignored، امنیت Linux/Windows، CodeQL، بازبینی وابستگی، بررسی workflow و گزارش جمعی fail-closed است. ممیزی سورس، طبقه‌بندی و سقف 799 خط برای هر فایل را کنترل و اندازهٔ قابل‌مقایسهٔ سورس و تست را گزارش می‌کند؛ پایین‌تر بودن مجموع از baseline قبلی شرط نیست. کیفیت به شاهد بازبینی حذف و حفظ رفتار و اجرای واقعی تست نیاز دارد، نه صرفاً تعداد خط کمتر. گزارش کامل job/case و SHA آزمایش‌شدهٔ همان revision را بررسی کنید؛ موفقیت اجرای مبنا، تغییر بعدی یا برابری کامل رفتار را تأیید نمی‌کند. ابزار Dependabot وابستگی‌های Cargo، Actions و کانتینر را دنبال می‌کند؛ ممیزی سخت‌گیرانهٔ Cargo، rustfmt، Clippy، actionlint و zizmor اجباری‌اند.

گزارش ترجمه را کنار سند و در تمام نه مرحله تکمیل کنید. برنامه گزارش عملیاتی جداگانه با زمان UTC در `./logs` می‌نویسد؛ `REVAYAT_LOG_DIR` محل و `REVAYAT_LOG_LEVEL` یکی از `DEBUG`، `INFO`، `WARNING` یا `ERROR` را تعیین می‌کند. این گزارش فقط نام دستهٔ فرمان، دسته و کد خروج و مدت اجرا را ثبت می‌کند و شامل آرگومان، خروجی ابزار یا مسیر خصوصی نیست. اگر برنامه نتواند گزارش را در فایل بنویسد، ادامهٔ گزارش را در خروجی خطا می‌فرستد.

اگر هنگام تحویل فایل هشدار بازیابی دیدید، `recovery.json`، فایل‌های موقتی را که در آن نام برده شده و فایل مقصد را کنار هم نگه دارید. پیش از تلاش دوباره، نسخهٔ قبلی را با نسخهٔ آمادهٔ تحویل مقایسه کنید. ممکن است شخص دیگری در این فاصله فایل مقصد را ویرایش کرده باشد.

## نویسنده

Kiaro Sama — [KiaroSama](https://github.com/KiaroSama)

## مجوز

[GNU GPL نسخهٔ ۳ یا بالاتر](LICENSE). ابزارهای اختیاری و اسناد منبع مجوز خود را دارند.

## حمایت مالی

اگر این پروژه به کارتان آمده، حمایت مالی قدردانی می‌شود. نشانی‌ها و شبکه‌ها در [بخش حمایت انگلیسی](README.md#donate) آمده‌اند.

</div>
