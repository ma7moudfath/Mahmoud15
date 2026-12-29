# HTTP Custom PC — PyCustom Tunnel v2

نسخة متكاملة للكمبيوتر مستوحاة من تطبيق **HTTP Custom** بواجهة داكنة مدمجة ودعم شامل لـ:
- **SSH Direct**
- **SSH + HTTP Payload** (مع Payload Generator كامل + split / delay_split / instant_split / rotate)
- **SSH + SSL/TLS (SNI)**
- **SSH + SSL/TLS + HTTP Payload**
- **SSH + WebSocket (WS / WSS)**
- **V2Ray / Xray بكل أنواعه**:
  - **VMess** (`vmess://`)
  - **VLESS** (`vless://` مع دعم TLS و REALITY و Flow مثل `xtls-rprx-vision`)
  - **Trojan** (`trojan://`)
  - **Shadowsocks** (`ss://`)
  - يدعم شبكات: `tcp` و `ws` و `grpc` و `httpupgrade`.
- **بروكسي محلي تلقائي**: `SOCKS5` (`127.0.0.1:10808`) و `HTTP` (`127.0.0.1:10809`) + خيار تفعيل بروكسي الويندوز تلقائياً واسترجاعه عند قطع الاتصال.
- **حفظ وقفل ملفات الإعدادات (`.pct`)** بكلمة مرور اختيارية.

## طريقة التحويل إلى ملف `.exe` (بضغطة واحدة على ويندوز)
1. فك الضغط عن المجلد.
2. تأكد من تثبيت **Python 3** (مع تفعيل خيار **Add Python to PATH**).
3. اضغط مرتين على **`build_exe.bat`**.
4. بعد انتهاء البناء ستجد الملف التنفيذي الجاهز في:
   `dist\PyCustomTunnel.exe`

## تفعيل V2Ray / Xray (مهم)
لتشغيل روابط `vmess://` و `vless://` و `trojan://` و `ss://`:
- حمّل **`xray.exe`** من الإصدارات الرسمية لـ **Xray-core** للويندوز.
- ضعه داخل مجلد `bin` بجانب `PyCustomTunnel.exe` (أو حدد مساره من تبويب **Proxy**).

## ملاحظة بخصوص ملفات `.hc`
البرنامج يقرأ ويحفظ ملفات الإعدادات الخاصة به بصيغة `.pct` (JSON مشفّر اختيارياً بكلمة مرور)، ولا يقرأ ملفات `.hc` المشفرة الخاصة بتطبيق Android الأصلي لأنها بصيغة مغلقة المصدر.

## لا يوجد لديك Python على جهازك؟
أضفت لك طريقتين بدون أي تثبيت يدوي:
1. **تلقائياً على ويندوز 10/11**: اضغط مرتين على **`build_exe_auto.bat`** — سيقوم بتثبيت Python تلقائياً عبر `winget` ثم يبني لك `dist\PyCustomTunnel.exe` ويفتح المجلد تلقائياً.
2. **البناء السحابي بدون أي تثبيت على جهازك**: ارفع محتويات المجلد إلى مستودع مجاني على GitHub، وسيعمل ملف `.github/workflows/build-exe.yml` تلقائياً لبناء **`PyCustomTunnel.exe`** على سيرفر ويندوز وتحميله جاهزاً من تبويب **Actions**.
