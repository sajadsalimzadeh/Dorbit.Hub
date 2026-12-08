# Dorbit.Hub

سرور تونل عمومی TCP و HTTP/WebSocket، همراه CLI و پنل مدیریت. این پروژه مستقل از ShareUSB بیلد و منتشر می‌شود و هیچ شناختی از USB ندارد.

## توسعه، تست و انتشار

همهٔ فرمان‌ها از پوشهٔ Dorbit.Hub اجرا می‌شوند. پیش‌نیاز: .NET SDK 10 و PowerShell 7.

```powershell
dotnet build Dorbit.Hub.slnx
pwsh -File scripts/Test.ps1
pwsh -File scripts/Publish.ps1
pwsh -File scripts/Pack.ps1
```

خروجی عادی در `artifacts/publish/<rid>` و خروجی compact در `artifacts/compact/<rid>` ساخته می‌شود. اسکریپت Pack فایل SHA256SUMS.txt تولید می‌کند. مسیر نسبی OutputDirectory نسبت به همین پروژه محاسبه می‌شود.
برای انتخاب سیستم‌عامل در Publish از `-Runtimes win-arm64,linux-x64` استفاده کنید.
در ویندوز، فایل‌های `publish-linux.cmd` و `publish-win.cmd` در ریشهٔ پروژه به‌ترتیب خروجی `linux-x64` و `win-x64` می‌سازند. پس از موفقیت، پوشهٔ خروجی در Explorer باز می‌شود؛ در صورت خطا، پنجره برای مشاهدهٔ پیام خطا روی `pause` می‌ماند.
تنظیمات بیلد، solution، تست‌ها و اسکریپت‌ها مستقل از پوشهٔ والد هستند.

## اجرای Hub

تنظیمات سرور از آرگومان‌های CLI مانند `--urls`، `--data`، `--public-url` و `--trusted-proxy` گرفته می‌شوند. مسیر داده با `--data` قابل تعیین است و پیش‌فرض آن `../data` است؛ مسیرهای نسبی داده نسبت به پوشهٔ فایل اجرایی محاسبه می‌شوند.

```powershell
Dorbit.Hub.exe server start --urls http://127.0.0.1:5080 --data ./data
```

پنل را در `http://127.0.0.1:5080` باز کنید. حساب اولین اجرا **admin / admin** است. پیش از مدیریت کاربران، تغییر رمز به رمزی حداقل ۱۰کاراکتری اجباری است. سپس کاربر بسازید و `Maximum published tunnels` را تعیین کنید. مقدار ۲ یعنی دو تونل منتشرشده؛ تعداد جریان‌های TCP زیر هر تونل جزو این سهمیه نیست. صفر، انتشار تونل را ممنوع می‌کند.

تغییر کاربر، غیرفعال‌کردن یا تغییر رمز او، تونل‌های فعلی‌اش را قطع می‌کند تا تنظیمات جدید اعمال شوند. ویرایش سقف و وضعیت کاربر، رمز او را تغییر نمی‌دهد. سقف اولیهٔ `admin` صفر است؛ برای استفاده از همین حساب در CLI، ردیف admin را Edit کنید، سقف را مثلاً ۲ بگذارید و ذخیره کنید. مدیر از این فرم غیرفعال نمی‌شود و رمز او فقط از بخش تغییر رمز عوض می‌شود. فایل `users.json` رمزها را با PBKDF2 و salt مجزا نگه می‌دارد. پنل از session با انقضا، کوکی HttpOnly و SameSite و محافظت CSRF استفاده می‌کند.

در پنل، افزودن کاربر رمز ۲۰کاراکتری تصادفی شامل حروف کوچک، بزرگ و عدد تولید می‌کند. رمز جدید با دکمهٔ Copy password قابل کپی است؛ در جدول کاربران نیز دکمهٔ کلید (Reset password) رمز جدیدی تولید و تونل‌های فعال کاربر را قطع می‌کند. ویرایش مشخصات کاربر رمز را تغییر نمی‌دهد. رمز تولیدشده فقط تا بستن پنل نمایش رمز یا بارگذاری مجدد صفحه در دسترس است و در داده‌ها فقط هش آن ذخیره می‌شود. بازنشانی رمز ادمین از عملیات کاربران ممکن نیست و از Change password بالای صفحه انجام می‌شود.

سرور عمومی را پشت HTTPS قرار دهید؛ نمونهٔ Caddy و سرویس systemd در `deploy` است:

```text
Dorbit.Hub server start --urls http://127.0.0.1:5080 --data /var/lib/dorbit --public-url https://hub.example.com --trusted-proxy 127.0.0.1
```

`--trusted-proxy` فقط IP پراکسی مورداعتماد است. بدون این گزینه، `X-Forwarded-For` نادیده گرفته می‌شود. برای درست‌بودن IP عمومی و شناسه، پراکسی باید IP اصلی را ارسال کند. نمونهٔ Caddy این کار را انجام می‌دهد. TLS می‌تواند مستقیماً با تنظیمات استاندارد Kestrel و متغیرهای محیطی گواهی هم فعال شود. سرور دادهٔ HTTPS داخل تونل را دست‌نخورده عبور می‌دهد؛ TLS مربوط به WSS، مستقل از TLS دادهٔ TCP مقصد است.

### nginx و خطای 403 ورود

نمونهٔ کامل در [deploy/nginx.conf](deploy/nginx.conf) است. دامنه و مسیر گواهی‌ها را جایگزین کنید. اگر nginx و Hub روی یک سرور هستند، `proxy_pass http://127.0.0.1:5080` را به همراه `--trusted-proxy 127.0.0.1` در فرمان اجرای Hub استفاده کنید؛ اگر پراکسی روی سیستم دیگری است، IP همان پراکسی را مشخص کنید.

داخل `location /` این هدرها لازم‌اند:

```nginx
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

ورود، Origin مرورگر را با Host و scheme درخواست مقایسه می‌کند. اگر HTTPS روی nginx خاتمه یابد ولی Hub درخواست را HTTP ببیند، یا nginx هدر Host را با آدرس upstream جایگزین کند، `/api/login` پاسخ 403 می‌دهد. تنظیم `--public-url` به‌تنهایی این مشکل را حل نمی‌کند؛ هدرهای بالا و اعتماد به IP پراکسی هر دو لازم‌اند. بررسی Origin باید فعال بماند.

پس از تغییر فرمان اجرای سرویس، Hub را restart کنید. برای systemd، در صورت ویرایش فایل service ابتدا `sudo systemctl daemon-reload` و سپس `sudo systemctl restart dorbit-hub` را اجرا کنید. تنظیم nginx را با `sudo nginx -t` بررسی کنید و در صورت موفقیت با `sudo systemctl reload nginx` اعمال کنید.

Linux: فایل خروجی `Dorbit.Hub` را executable کنید، کاربر سرویس `dorbit` بسازید، فایل‌ها را در `/opt/dorbit` قرار دهید، دامنه را در Caddyfile و service جایگزین کنید و سرویس را راه‌اندازی کنید. Dockerfile هم با build context پوشهٔ Dorbit.Hub موجود است؛ حجم `/data` باید برای کاربر غیرریشهٔ کانتینر قابل نوشتن باشد. پنل و تونل‌ها از همان یک دامنه استفاده می‌کنند.

## انتشار پورت محلی با CLI

```powershell
Dorbit.Hub.exe client --server https://hub.example.com --user ali --port 3240
```

رمز در ترمینال به‌صورت مخفی پرسیده می‌شود. `--pass` و متغیر محیطی `DORBIT_PASSWORD` هم پشتیبانی می‌شوند. مقصد محلی همیشه `127.0.0.1:<port>` است. برنامه آدرسی مانند زیر چاپ می‌کند:

```text
wss://hub.example.com/tunnels/64-character-sha256
BASE_URL: https://hub.example.com/tunnels/64-character-sha256/
```

شناسه، SHA-256 متن canonical `publicIP + newline + localPort + newline + lowercaseUsername` است. رمز بخشی از شناسه نیست. تا وقتی IP عمومی، پورت و کاربر یکسان باشند، پس از قطع اتصال، راه‌اندازی مجدد یا تغییر رمز، همان مسیر تولید می‌شود. مسیر صرفاً زمانی در دسترس است که ارائه‌دهنده آنلاین باشد. پشت CGNAT، دو سیستم با IP عمومی، پورت و کاربر یکسان شناسهٔ یکسان دارند؛ برای آن‌ها پورت محلی یا کاربر متفاوت انتخاب کنید.

سقف تونل به‌صورت اتمیک در سرور اعمال می‌شود. ثبت دوبارهٔ یک مسیر هم‌زمان مجاز نیست. قطع اتصال با keepalive تشخیص داده می‌شود و CLI با تأخیر افزایشی و jitter دوباره وصل می‌شود. اتصال TCP در حال انتقال، پس از قطع شبکه قابل ادامه نیست؛ برنامهٔ مصرف‌کننده باید جریان جدید بسازد.


### اجرای Hub قبل از ورود به Windows

از خروجی compact و ترمینال Administrator اجرا کنید:

```powershell
Dorbit.Hub.exe client --server https://hub.example.com --user ali --port 5000 --startup
```

رمز به‌صورت مخفی دریافت می‌شود. سرویس خودکار `Dorbit.Hub.Client-5000` نصب و شروع می‌شود؛ برای هر پورت یک سرویس مستقل وجود دارد. نسخهٔ اجرایی به مسیر ثابت `%ProgramData%/Dorbit/Hub/Clients/5000/bin` کپی می‌شود و تنظیمات همان‌جا خارج از bin، با رمز DPAPI محافظت‌شده ذخیره می‌شوند. رمز در ImagePath سرویس قرار نمی‌گیرد. آدرس عمومی و وضعیت اتصال در `status.json` کنار تنظیمات نوشته می‌شوند و گزارش‌ها در Windows Event Log موجودند. سرویس از Services ویندوز قابل Stop/Start است. فرمان زیر فقط سرویس همان پورت را حذف می‌کند و تنظیمات را نگه می‌دارد:

```powershell
Dorbit.Hub.exe client --remove-startup --port 5000
```

`--startup` برای Windows است؛ سرور Hub همچنان روی Windows یا Linux قابل میزبانی است. فرمان قدیمی `client listen` با `client` جایگزین شده است.

## استفاده به‌عنوان BASE_URL برای HTTP و WebSocket

اگر سرویس HTTP محلی روی `127.0.0.1:5000` دارید:

```powershell
Dorbit.Hub.exe client --server http://127.0.0.1:5080 --user ali --port 5000
```

مقدار چاپ‌شدهٔ `BASE_URL` را مستقیماً در برنامه قرار دهید:

```text
BASE_URL=http://127.0.0.1:5080/tunnels/HASH/
POST http://127.0.0.1:5080/tunnels/HASH/api/items?category=usb
     → POST http://127.0.0.1:5000/api/items?category=usb
```

مسیر پس از HASH و Query با escape اصلی حفظ می‌شود. متدهای GET، POST، PUT، PATCH، DELETE، OPTIONS، HEAD، TRACE و متدهای سفارشی، بدنهٔ باینری/JSON، multipart، Authorization، Cookie، Host و هدرهای برنامه منتقل می‌شوند. Status و بدنه و هدرهای پاسخ، از جمله چند Set-Cookie و Content-Encoding، بازگردانده می‌شوند. هدرهای مربوط به هر اتصال مانند Connection و Transfer-Encoding را پراکسی طبق پروتکل مدیریت می‌کند؛ انتقال HTTP بایت‌به‌بایت و بدون بازسازی فریم نیست.

WebSocket عادی هم روی `ws://127.0.0.1:5080/tunnels/HASH/chat` کار می‌کند و مسیر `/chat`، Headerهای handshake، subprotocol و پیام‌های text/binary تا WebSocket محلی منتقل می‌شوند. برای این حالت، سرویس محلی باید HTTP/WS صحبت کند؛ HTTPS/WSS عمومی در Hub یا پراکسی جلوی آن خاتمه می‌یابد. برای عبور خام HTTPS محلی، حالت TCP در بخش بعد همچنان قابل استفاده است.

بدنه‌های بزرگ و پاسخ‌های جریانی مانند SSE بدون بافر کامل منتقل می‌شوند؛ سقف ۱۶ KiB مربوط به API مدیریت است و روی آپلودهای تونل اعمال نمی‌شود. برنامهٔ محلی CORS و احراز هویت خودش را کنترل می‌کند. در HttpClient و کتابخانه‌هایی با حل مسیر نسبی، `/` انتهای BASE_URL را حفظ کنید و مسیر نسبی مانند `api/items` بدهید؛ مسیر `/api/items` با اسلش ابتدایی طبق قواعد URL از ریشهٔ دامنه شروع می‌شود.

Location و URLهای نوشته‌شده داخل HTML و Path/Domain کوکی‌ها خودکار بازنویسی نمی‌شوند؛ اگر سرویس URL مطلق از ریشه تولید می‌کند، public base path آن را با مسیر تونل تنظیم کنید. این انتشار مبتنی بر مسیر است و HTTPS عمومی نیز به گواهی و تنظیم دامنه نیاز دارد.

**سازگاری پروتکل:** کلاینت‌ها باید قرارداد نسخهٔ شبکهٔ سرور را رعایت کنند. مصرف‌کننده‌های TCP/USB اکنون Header داخلی `X-Dorbit-Transport: tcp-v1` را می‌فرستند تا از WebSocket عادی برنامه تفکیک شوند. داده‌ها و `users.json` فعلی را نگه دارید؛ خطای 409 سهمیه/تونل تکراری در CLI توضیح داده می‌شود.

## مصرف تونل برای سایر برنامه‌های TCP

```powershell
Dorbit.Hub.exe client connect --address wss://hub.example.com/tunnels/ID --port 5000
```

برنامهٔ مصرف‌کننده به `127.0.0.1:5000` متصل می‌شود. برای هر اتصال، یک جریان مستقل دوطرفه روی WebSocket ساخته می‌شود. دادهٔ باینری HTTP، HTTPS، USB/IP یا هر پروتکل TCP دیگری عبور می‌کند. این حالت، علاوه بر reverse proxy HTTP بخش قبل، برای دسترسی خام TCP فراهم است. UDP در این نسخه پشتیبانی نمی‌شود.

هر دو سیستم کاربر فقط اتصال خروجی به Hub دارند؛ Port Forward، ساب‌دامنهٔ جدا یا بازکردن پورت ورودی روی سیستم آن‌ها لازم نیست. فقط سرور Hub باید از اینترنت قابل دسترس باشد. آدرس تونل عمومی است؛ پروتکل مقصد باید احراز هویت خودش را اعمال کند. Hub برای **انتشار** تونل همیشه حساب و رمز می‌خواهد، ولی احراز هویت مصرف‌کننده را به برنامهٔ ارائه‌دهنده واگذار می‌کند.


## استقرار Docker

از همین پوشه اجرا کنید: `docker build -f deploy/Dockerfile -t dorbit-hub .`

قرارداد شبکه در [docs/PROTOCOL.md](docs/PROTOCOL.md) است. تست‌ها از TCP، Kestrel و WebSocket واقعی روی loopback استفاده می‌کنند. اجرای Linux و ثبت واقعی Windows Service و reboot باید در محیط مقصد بررسی شوند.
