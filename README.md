<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:040705,55:0F3B2C,100:C8F58A&height=210&section=header&text=Hisn&fontSize=66&fontColor=C8F58A&fontAlignY=36&desc=Ransomware%20early%20warning%20and%20response%2C%20written%20in%20Rust&descSize=16&descAlignY=58" width="100%" alt="Hisn" />

<p>
  <img src="https://img.shields.io/badge/rust-stable-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square&logo=rust&logoColor=C8F58A" alt="Rust stable" />
  <img src="https://img.shields.io/badge/platform-windows%20%7C%20linux-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/tests-48%20passing-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square" alt="Tests" />
  <a href="https://github.com/RiyadhAlotaibi/Hisn/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/RiyadhAlotaibi/Hisn/ci.yml?branch=main&label=ci&color=C8F58A&labelColor=0C120E&style=flat-square" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-C8F58A?color=C8F58A&labelColor=0C120E&style=flat-square" alt="MIT License" /></a>
</p>

يرصد <b>Hisn</b> (<i>حصن</i> بالعربية) برامج الفدية أثناء عملها، ويستطيع إيقافها.

</div>

<div dir="rtl">

يراقب Hisn مجلداتك، ويزرع فيها ملفات خداعية لا ينبغي أن يلمسها شيء أبدا، ثم يحسب درجة (score) لما يرصده: محتوى يصبح عشوائيا فجأة، وترويسات (headers) لم تعد تطابق نوع ملفها، وملفات تعاد تسميتها بامتداد <span dir="ltr">`.locked`</span>، ورسائل فدية تظهر، وموجات متلاحقة من إعادة الكتابة، وأوامر تمسح النسخ الظلية (shadow copies). وحين تتجاوز الدرجة عتبة حرجة، يخبرك بالعملية (process) المسؤولة، ويعلّقها أو ينهيها إن طلبت منه ذلك. ويكتب Hisn كل حدث في سجل JSONL يمكن تحويله إلى تقرير حادثة مستقل بصيغة HTML.

<p align="center">
  <img src="docs/demo.jpg" width="94%" alt="أمر hisn demo وهو يوقف محاكاة لهجوم فدية"/>
</p>

<p align="center">
  <img src="docs/report.jpg" width="94%" alt="تقرير حادثة بصيغة HTML من Hisn"/>
</p>

## المحتويات

- [لماذا؟](#لماذا)
- [كيف يعمل الكشف](#كيف-يعمل-الكشف)
- [البدء السريع](#البدء-السريع)
- [شاهده وهو يعمل: `hisn demo`](#شاهده-وهو-يعمل-hisn-demo)
- [الاستخدام](#الاستخدام)
- [أوضاع الاستجابة والسلامة](#أوضاع-الاستجابة-والسلامة)
- [البنية المعمارية](#البنية-المعمارية)
- [القيود](#القيود)
- [خارطة الطريق](#خارطة-الطريق)
- [المؤلف](#المؤلف)
- [الترخيص](#الترخيص)

## لماذا؟

تنجز برامج الفدية عملها التخريبي في دقائق. تفيد النسخ الاحتياطية بعد الهجوم، لكن كل ملف يشفر قبل أن ينتبه أحد هو ملف يجب استعادته، وكثير من الهجمات تبدأ بحذف النسخ الظلية المحلية. أما برامج مكافحة الفيروسات القائمة على التواقيع فلا ترى السلالة الجديدة أو التي أعيد حزمها. لكن سلوك برنامج الفدية أصعب تغييرا بكثير: فلا بد له أن يقرأ ملفاتك، ويكتب فوقها بيانات مشفرة، ويغير أسماءها، ويترك رسالة.

يراقب Hisn هذا السلوك تحديدا، في وضع المستخدم (user mode)، دون driver ودون خدمة سحابية. وهو صغير بما يكفي لتقرأ شيفرته كاملة في بضع ساعات، وقد صمم ليكون جرس إنذار إضافيا على محطة العمل، وأداة مختبر لتعلم كيف يعمل الكشف السلوكي، وأساسا تبني عليه.

## كيف يعمل الكشف

يحوّل Hisn كل تغيير في نظام الملفات داخل المجلدات المراقبة إلى صيغة موحدة (إنشاء، تعديل، إعادة تسمية، حذف)، ثم يفحصه. وكل فحص تتحقق شروطه ينتج **إشارة** (signal) لها وزن. ويجمع Hisn أوزان الإشارات خلال نافذة زمنية منزلقة (sliding window) مدتها 10 ثوان افتراضيا، مع سقف لكل نوع من الإشارات، كي لا يستطيع فحص واحد كثير التنبيهات أن يرفع الدرجة وحده.

| الإشارة | ما يطلقها | الوزن | السقف لكل نافذة | خطورة الإشارة |
|---|---|---:|---:|---|
| `canary` | تعديل ملف خداعي زرعه الأمر `hisn canary plant`، أو إعادة تسميته، أو حذفه | 100 | 200 | حرجة |
| `suspicious_command` | سطر أوامر لعملية قيد التشغيل يطابق `vssadmin delete shadows` أو `wmic shadowcopy delete` أو `bcdedit ... recoveryenabled no` أو `wbadmin delete catalog` وما يشبهها | 80 | 160 | حرجة |
| `ransom_note` | ظهور ملف مثل `README_DECRYPT*.txt` أو <span dir="ltr">`HOW_TO_RECOVER*`</span> أو <span dir="ltr">`!!!_READ_ME*`</span> أو <span dir="ltr">`_readme.txt`</span> | 50 | 100 | عالية |
| `known_ransom_extension` | إعادة تسمية ملف بامتداد معروف لبرامج الفدية (<span dir="ltr">`.locked`</span>، <span dir="ltr">`.encrypted`</span>، <span dir="ltr">`.lockbit`</span>، <span dir="ltr">`.wncry`</span>، <span dir="ltr">`.ryk`</span> وأكثر من 50 امتدادا آخر) | 35 | 105 | عالية |
| `magic_mismatch` | ملف <span dir="ltr">`.docx/.xlsx/.pdf/.png/.jpg/.zip/...`</span> لم يعد يبدأ بـ magic bytes الخاصة بنوعه | 20 | 60 | متوسطة |
| `entropy_spike` | المحتوى المعاد كتابته قريب من 8 bits/byte، وكان الملف قبل ذلك أقل بوضوح (أو هو من نوع نصي) | 15 | 60 | متوسطة |
| `suspicious_extension` | إعادة تسمية ملف بامتداد يبدو عشوائيا طوله من 5 إلى 8 أحرف (<span dir="ltr">`.x7k2q`</span>) | 15 | 45 | متوسطة |
| `burst` | 15 ملفا مختلفا أو أكثر بين تعديل وإعادة تسمية وحذف داخل نافذة واحدة | 30 | 30 | متوسطة |

**العتبات:** الدرجة 30 تعني `MEDIUM`، و60 تعني `HIGH`، و100 تعني `CRITICAL`. ولا تحدث أي استجابة (تعليق أو إنهاء) إلا عند المستوى الحرج. ويحرك الخيار <span dir="ltr">`--critical`</span> العتبات الثلاث كلها بالنسبة نفسها.

**قياس entropy دون الإنذارات الكاذبة المعتادة (false positives).** يأخذ Hisn عينة من أول 32 KiB وآخر 32 KiB في الملف، ويحسب Shannon entropy. تبلغ entropy البيانات المشفرة نحو 7.99 bits/byte، لكن ملفات Office المبنية على zip وصور JPEG ومقاطع الفيديو تبلغ ذلك أيضا. لذلك يقارن Hisn الملف بما كان عليه من قبل: يأخذ خط أساس (baseline) عند بدء التشغيل (حتى <span dir="ltr">`--baseline-limit`</span> من الملفات)، ومن كل عملية إنشاء ملف يرصدها. ولا يعد Hisn التغير قفزة إلا إذا كان الملف عند 6.8 bits/byte أو أقل، ثم ارتفع بمقدار 1.0 على الأقل ليبلغ 7.5 أو أكثر. وإذا لم يوجد خط أساس، فلا يحكم Hisn إلا على الأنواع التي تكون entropy فيها منخفضة عادة (النصوص وCSV والشيفرة المصدرية وصيغ Office القديمة وBMP وWAV). أما إعادة كتابة ملف <span dir="ltr">`.zip`</span> أو <span dir="ltr">`.mp4`</span> بمحتوى مضغوط آخر فليست إشارة.

**ملفات canary.** الملفات الخداعية ملفات تبدو حقيقية ومحتواها سليم بحسب نوعها، وأسماؤها مختارة لتظهر أولا أو أخيرا عند سرد محتويات المجلد (<span dir="ltr">`000_passwords.docx`</span>، <span dir="ltr">`00_bank_statement_2026.pdf`</span>، <span dir="ltr">`~$budget_2026.xlsx`</span>، `zzz_recovery_keys.txt`)، لأن معظم برامج التشفير الخبيثة تمر على المجلدات بترتيب الأسماء. ويسجل Hisn كل ملف canary مع قيمة SHA-256 الخاصة به في ملف manifest، لذلك يحذف الأمر `hisn canary remove` تلك الملفات بعينها ولا شيء غيرها، ويترك أي ملف canary تغير محتواه في مكانه ما لم تمرر الخيار <span dir="ltr">`--force`</span>.

**تحديد العملية المسؤولة (attribution) على Windows.** يسأل Hisn واجهة Restart Manager في Windows (`RmStartSession`، `RmRegisterResources`، `RmGetList`) عن العمليات التي تبقي الملف المتأثر مفتوحا. وكثيرا ما لا يبلغ Windows عن الكتابة إلا بعد أن تغلق العملية الكاتبة الملف، لذلك يمسح Hisn أيضا ذلك المجلد في الخلفية بعد أول إشارة، بحثا عن الملفات المفتوحة في تلك اللحظة. فإذا تبين لاحقا أن أحد هذه الملفات صار مشفرا، نسب المسؤولية إلى العملية التي شوهدت تمسكه، ولو بأثر رجعي. ولا يحمّل Hisn أي عملية مسؤولية ملف إلا إذا شوهدت تمسكه فعلا. أما أوامر تدمير النسخ الاحتياطية فينسبها مراقب العمليات الدوري (process poller) مباشرة. ويعرض Hisn رقم العملية (PID) ومسار ملفها التنفيذي وسطر أوامرها متى كانت مرئية. وعلى المنصات الأخرى تظهر العملية المسؤولة عن الملفات على أنها غير معروفة.

## البدء السريع

المتطلبات: نسخة stable من Rust toolchain. يحصل Windows 10/11 على جميع الميزات، أما Linux فيشغّل كل شيء ما عدا تحديد العملية المسؤولة عن الملفات.

</div>

```sh
git clone https://github.com/RiyadhAlotaibi/Hisn.git
cd Hisn
cargo build --release

# See it detect and stop a (simulated) attack, no setup needed
./target/release/hisn demo

# Protect your own folders
./target/release/hisn canary plant                      # Documents, Desktop, Pictures
./target/release/hisn watch --log events.jsonl          # alert only (default)
./target/release/hisn watch --respond suspend --log events.jsonl

# Turn a log into an incident report
./target/release/hisn report events.jsonl --html report.html
```

<div dir="rtl">

## شاهده وهو يعمل: `hisn demo`

ينشئ الأمر `hisn demo` مجلدا مؤقتا، ويملؤه بمستندات نموذجية مولدة، ويزرع فيه ملفات canary، ويشغّل المراقبة، ثم يطلق المحاكي الآمن في عملية منفصلة كي "يشفر" ذلك المجلد. وتقتصر الاستجابة على PID المحاكي، فلا يمكن للعرض أبدا أن يوقف أي شيء آخر. وهذه مخرجات حقيقية من نسخة release على Windows 11 (المسارات مختصرة، والمخرجات الكاملة في [`docs/demo-output.txt`](docs/demo-output.txt)):

</div>

```text
  HISN  ransomware early warning and response
  v0.1.0  demo

  files      24 generated samples, 4 canaries

  [simulator] encrypting 000_passwords.docx
  [simulator] dropped README_DECRYPT_FILES.txt
  [simulator] encrypting 00_bank_statement_2026.pdf
  23:24:36.727  CRITICAL  canary                  000_passwords.docx                  canary content modified  score 100
  23:24:36.736  [CRITICAL ALERT]  score 100 in 10s window, signals: canary, no process attributed yet
  23:24:36.736  HIGH      known_ransom_extension  000_passwords.docx.locked           renamed to .locked  score 135
  23:24:36.745  MEDIUM    entropy_spike           000_passwords.docx.locked           entropy 4.54 -> 7.98 bits/byte  score 150
  23:24:36.745  MEDIUM    magic_mismatch          000_passwords.docx.locked           header is not a valid .docx  score 170
  23:24:36.752  HIGH      ransom_note             README_DECRYPT_FILES.txt            ransom note file name  score 220
  ...
  23:24:37.359  [RESPONSE]  killed hisn.exe (pid 20136): terminated (done)

  DEMO SUMMARY
  encrypted  3 of 28 files before the attack ended
  detected   first signal +0.56s after the simulator was launched
  critical   +0.57s after launch, peak score 460
  response   kill hisn.exe (pid 20136), the simulator process
```

<div dir="rtl">

المحاكي هو الملف التنفيذي `hisn.exe` نفسه حين يعمل بالأمر `hisn simulate`، ولهذا تحمل العملية التي أنهيت هذا الاسم. تنويعات مفيدة:

</div>

```sh
hisn demo --no-canary                  # behaviour heuristics only, no decoys
hisn demo --respond alert              # detect but do not stop
hisn demo --html report.html --keep    # write a report and keep the folder
```

<div dir="rtl">

يوجد تقرير ناتج عن تشغيل العرض التجريبي في [`docs/sample-report.html`](docs/sample-report.html) (نزّله وافتحه في المتصفح). ويحتوي على حكم نهائي، ورسم بياني للدرجة عبر الزمن تظهر فيه العتبات، وتفصيل للإشارات، والعمليات المسؤولة، والملفات المتأثرة، والخط الزمني الكامل.

**المحاكي آمن بحكم تصميمه.** فهو لا يعمل إلا في مجلد جديد أو فارغ، أو مجلد لا يحوي سوى ملفات أنشأها بنفسه (يتتبعها عبر ملف علامة اسمه <span dir="ltr">`.hisn-simulator.json`</span>)، ومعها ملفات canary غير المعدلة الخاصة بـ Hisn إذا مرر إليه ملف manifest صراحة. ووجود أي ملف آخر، أو أي مجلد فرعي، أو أي symlink، يجعله يرفض العمل قبل أن يلمس أي شيء. أما "التشفير" الذي يجريه فهو XOR مع keystream يولده SplitMix64 من بذرة (seed): يكفي ليبدو كبيانات مشفرة أمام كل الفحوص الاستدلالية (heuristics)، ويمكن عكسه، وليس تشفيرا حقيقيا.

## الاستخدام

| الأمر | الوصف |
|---|---|
| <span dir="ltr">`hisn watch [DIR]...`</span> | يراقب المجلدات (افتراضيا: Documents وDesktop وPictures) ويستجيب. وينتهي برمز الخروج 3 إذا بلغت الدرجة المستوى الحرج. |
| <span dir="ltr">`hisn canary plant [DIR]...`</span> | يزرع الملفات الخداعية ويسجلها في ملف manifest. ولا يكتب فوق ملف موجود أبدا. |
| `hisn canary list` | يعرض كل ملفات canary المزروعة وحالة كل منها: سليم أو معدل أو مفقود. |
| `hisn canary remove [--force]` | يحذف ملفات canary المسجلة، ولا شيء غيرها. |
| `hisn simulate --dir DIR` | يشغّل المحاكي الآمن (<span dir="ltr">`--files`</span>، <span dir="ltr">`--pace-ms`</span>، <span dir="ltr">`--seed`</span>، <span dir="ltr">`--prepare-only`</span>). |
| `hisn demo` | عرض تجريبي كامل من البداية إلى النهاية في مجلد مؤقت. |
| `hisn report LOG --html OUT` | يبني من سجل JSONL تقرير حادثة مستقلا بصيغة HTML. |

| الخيار (watch) | القيمة الافتراضية | المعنى |
|---|---|---|
| <span dir="ltr">`--respond alert\|suspend\|kill`</span> | `alert` | الإجراء المتخذ ضد العمليات المسؤولة عند بلوغ الدرجة الحرجة |
| <span dir="ltr">`--log FILE`</span> | لا يوجد | يضيف كل حدث إلى الملف بصيغة JSON lines (مع flush بعد كل حدث) |
| <span dir="ltr">`--window-secs N`</span> | `10` | طول النافذة المنزلقة لحساب الدرجة |
| <span dir="ltr">`--critical N`</span> | `100` | العتبة الحرجة (وتتغير معها العتبتان المتوسطة والعالية بالنسبة نفسها) |
| <span dir="ltr">`--burst N`</span> | `15` | عدد الملفات المختلفة المتغيرة في النافذة الواحدة الذي يعتبره Hisn موجة (burst) |
| <span dir="ltr">`--manifest FILE`</span> | <span dir="ltr">`%LOCALAPPDATA%\Hisn\canaries.json`</span> | ملف manifest لملفات canary (<span dir="ltr">`~/.local/share/hisn/`</span> على Linux) |
| <span dir="ltr">`--baseline-limit N`</span> | `2000` | عدد الملفات التي يأخذ منها عينات عند البدء لبناء خطوط أساس entropy (والقيمة 0 تعطل ذلك) |
| <span dir="ltr">`--no-attribution`</span> | معطل | يتخطى استعلامات Restart Manager |
| <span dir="ltr">`--no-proc-scan`</span> | معطل | يتخطى المراقب الدوري لأوامر تدمير النسخ الاحتياطية |
| <span dir="ltr">`--duration SECS`</span> | بلا توقف | يتوقف بعد مدة محددة |
| <span dir="ltr">`-v, --verbose`</span> | معطل | يطبع الأحداث المعلوماتية أيضا |
| <span dir="ltr">`--color auto\|always\|never`</span> | `auto` | ألوان الطرفية (مع احترام `NO_COLOR`) |

يحتوي كل سطر في سجل JSONL على `ts` و`t_ms` و`kind` (`session_start`، `signal`، `alert`، `response`، `info`، `session_end`) و`severity`، وعند الحاجة على `signal` و`path` و`weight` و`score` و`process` (`pid`، `name`، `exe`، `cmdline`) و`action` و`ok`.

## أوضاع الاستجابة والسلامة

| الوضع | ما يحدث عند المستوى الحرج | قابل للتراجع |
|---|---|---|
| `alert` (الافتراضي) | تنبيه وتسجيل فقط | لا شيء للتراجع عنه |
| `suspend` | تعليق كل خيوط التنفيذ (threads) في العملية المسؤولة (Toolhelp snapshot + `SuspendThread`؛ و`SIGSTOP` على Linux) | نعم، استأنفها عبر Process Explorer أو `kill -CONT` |
| `kill` | إنهاء العملية المسؤولة (`TerminateProcess`؛ و`SIGKILL` على Linux) | لا |

قواعد السلامة التي تسري في كل الأوضاع:

- لا تحدث أي استجابة إلا حين تكون درجة النافذة عند العتبة الحرجة أو فوقها، ولا تستهدف إلا العمليات التي ثبتت مسؤوليتها بدليل (file handle تمسكه العملية، أو سطر أوامر مطابق). ولا يتخذ Hisn أكثر من إجراء واحد ضد العملية الواحدة، ويسجل كل إجراء مع نتيجته.
- لا يتخذ Hisn أي إجراء ضد نفسه، ولا ضد سلسلة عمليات shell الأم التي شغّلته، ولا ضد العمليات ذات PID من 0 إلى 4، ولا ضد قائمة محمية من عمليات النظام (`System`، `smss`، `csrss`، `wininit`، `winlogon`، `services`، `lsass`، `svchost`، `explorer`، `dwm`، `MsMpEng`، `SearchIndexer` وغيرها).
- ابدأ بوضع `alert` بضعة أيام على جهازك، واقرأ السجل قبل الانتقال إلى `suspend`. وفضّل `suspend` على `kill`: فالإنذار الكاذب الذي ينتهي بالتعليق لا يكلف شيئا، أما الذي ينتهي بالإنهاء فقد يفقدك عملا لم تحفظه.
- شغّل Hisn بصلاحيات مرتفعة (elevated) إن أردت أن تنجح الاستجابة ضد العمليات التي تعمل باسم مستخدم آخر أو بمستوى integrity أعلى.

**إنذارات كاذبة متوقعة.** قد تبدو الأدوات التي تعيد كتابة ملفات كثيرة لأسباب مشروعة شبيهة ببرامج الفدية: أدوات تشفير الأقراص والتشفير على مستوى الملفات، وبرامج الأرشفة التي تعدّل الأرشيفات في مكانها، وبرامج النسخ الاحتياطي والمزامنة (OneDrive وDropbox) حين تستعيد المجلدات أو تعيد تنزيلها، وبرامج تحرير الصور حين تحوّل دفعات من الصور إلى صيغ مضغوطة، وأنظمة البناء العاملة داخل المجلدات المراقبة. راقب المجلدات التي تحفظ فيها المستندات، لا مجلدات البناء أو التخزين المؤقت، واترك الاستجابة على `alert` في الأجهزة التي تشغّل مثل هذه الأدوات.

## البنية المعمارية

</div>

```text
                 +------------------------- hisn watch / demo -------------------------+
                 |                                                                      |
  folders  --->  |  notify (ReadDirectoryChangesW / inotify)                            |
                 |        |                                                             |
                 |        v                                                             |
                 |  watch::Monitor  -- normalises events, pairs renames --------+      |
                 |        |                                                      |      |
                 |        v                                                      |      |
                 |  engine::Engine                                               |      |
                 |    heuristics  (extensions, ransom notes, magic bytes)        |      |
                 |    entropy     (head + tail sample, baseline per file)        |      |
                 |    canary set  (from the manifest)                            |      |
                 |    sliding window score  ->  alert levels                     |      |
                 |        |                         ^          ^                 |      |
                 |        |                         |          |                 |      |
                 |        |        baseline thread -+          |                 |      |
                 |        |        process poller (sysinfo) ---+ suspicious cmds |      |
                 |        |        attribution sweeper (Restart Manager) <-------+      |
                 |        v                                                             |
                 |  respond  (guard: protected list, self, parents)  suspend | kill     |
                 |        |                                                             |
                 |        v                                                             |
                 |  sinks: ui (live terminal)   event (JSONL log)                       |
                 +------------------------------------|---------------------------------+
                                                      v
                                     hisn report  ->  standalone HTML
```

<div dir="rtl">

| الوحدة | المسؤولية |
|---|---|
| `entropy` | حساب Shannon entropy وأخذ عينات من بداية الملف ونهايته |
| `heuristics` | امتدادات برامج الفدية، واختبار الامتدادات العشوائية، وأسماء رسائل الفدية، وmagic bytes، وقواعد الأوامر |
| `canary` | قوالب الملفات الخداعية، وزرعها وعرضها وحذفها بدقة عبر manifest يحفظ قيم SHA-256 |
| `engine` | الإشارات والأوزان والأسقف، والنافذة المنزلقة، ومستويات التنبيه، والاستجابات |
| `watch` | ربط مكتبة notify، وإقران أحداث إعادة التسمية، وخيوط التنفيذ الخاصة بخط الأساس ومراقب العمليات الدوري وماسح تحديد العملية المسؤولة |
| `attribution` | استعلامات Restart Manager، والتقسيم الثنائي للمجلدات (bisection)، وتفاصيل العمليات، وفحص الأوامر |
| `respond` | أوضاع الاستجابة، وحارس العمليات المحمية، والتعليق والإنهاء على كل منصة |
| `event` | سجلات الأحداث ووجهات إخراجها (JSONL، channel، الذاكرة) |
| `report` | تقرير حادثة بصيغة HTML مع CSS وSVG مضمنين فيه |
| `simulate` | المحاكي الآمن مع فحوص الملكية |
| `ui`، `cli`، `paths` | مخرجات الطرفية، وسطر الأوامر، والمجلدات الافتراضية، ومفاتيح المسارات |

## القيود

يصارحك Hisn بحدود ما تستطيعه أداة تعمل في وضع المستخدم.

- **يقلل الضرر ولا يمنعه.** يحتاج الكشف إلى أن تتغير بضعة ملفات، لذلك تضيع عادة بعض الملفات قبل الاستجابة. احتفظ بنسخ احتياطية حقيقية، معزولة عن الشبكة أو غير قابلة للتعديل.
- **ليس EDR كاملا.** لا يوجد kernel driver، ولا minifilter، ولا منع للكتابة قبل حدوثها. والبرمجيات الخبيثة التي تعمل في مستوى kernel، أو التي تملك صلاحيات تكفي لإنهاء Hisn أو تعميته، تستطيع تجاوزه.
- **تحديد العملية المسؤولة غير مضمون دائما.** فهو يعتمد على التقاط file handle وهو ما زال مفتوحا، أو سطر الأوامر والعملية ما زالت تعمل. وقد تفلت من التحديد برامج التشفير السريعة جدا، والشيفرة المحقونة التي تعمل داخل عملية موثوقة، والتشفير عن بعد عبر SMB من جهاز آخر. ومن دون تحديد العملية المسؤولة يظل Hisn ينبهك، لكنه لا يجد ما يعلّقه أو ينهيه.
- **أسطر أوامر العمليات ذات الصلاحيات المرتفعة** لا يراها Hisn إذا كان يعمل بصلاحيات عادية، لذلك يعمل فحص أوامر تدمير النسخ الاحتياطية على أفضل وجه حين يعمل Hisn بصلاحيات مرتفعة.
- **لا تستطيع entropy وحدها التمييز بين التشفير والضغط.** ويعوض Hisn ذلك بخطوط الأساس وأنواع الملفات، ولهذا فالكتابة الواحدة عالية entropy إشارة ضعيفة، والدرجة تجمع عدة إشارات.
- **التشفير المتقطع** (أي تشفير بعض الكتل فقط في الملفات الكبيرة) يضعف إشارة entropy، لكن فحوص الترويسة والامتداد تظل سارية.
- **تحديد العملية المسؤولة عن الملفات يقتصر على Windows** حاليا. أما على Linux فتعمل كل الإشارات الأخرى، ويستخدم التعليق والإنهاء `SIGSTOP`/`SIGKILL`. ويفترض أن ينجح البناء على macOS، لكن المشروع لم يختبر عليه.

## خارطة الطريق

- التشغيل كخدمة Windows مع إشعار في منطقة الإعلام (tray)
- تتبع عمليات I/O على الملفات عبر ETW (عند التشغيل بصلاحيات مرتفعة) لتحديد العملية الكاتبة بدقة
- ملف إعدادات TOML اختياري، واستثناءات لكل مجلد
- لقطة تلقائية (VSS) للمجلدات المتأثرة عند أول تنبيه عالي الخطورة
- ضبط FSEvents على macOS، وتحديد العملية المسؤولة عبر استعلامات شبيهة بـ `lsof`
- إصدارات موقعة، وحزمة winget

## المؤلف

من تطوير **Riyadh Alotaibi**، خبير في تقنية المعلومات ومتخصص في الذكاء الاصطناعي ومهندس قواعد بيانات، مقيم في الرياض بالمملكة العربية السعودية.

حساب GitHub: [github.com/RiyadhAlotaibi](https://github.com/RiyadhAlotaibi)

## الترخيص

المشروع منشور بموجب [MIT License](LICENSE). Copyright (c) 2026 Riyadh Alotaibi.

</div>
