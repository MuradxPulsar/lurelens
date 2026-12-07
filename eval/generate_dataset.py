"""Generate the 120-sample labeled AZ/RU/EN social engineering evaluation dataset (dataset.jsonl)."""

from __future__ import annotations

import json
from pathlib import Path

OUT_FILE = Path(__file__).resolve().parent / "dataset.jsonl"


def build_samples() -> list[dict]:
    samples: list[dict] = []
    idx = 1

    def add(label: int, lang: str, channel: str, text: str, extra: dict | None = None) -> None:
        nonlocal idx
        samples.append({
            "id": f"EVAL-{idx:03d}",
            "label": label,  # 1 = malicious, 0 = legitimate
            "lang": lang,
            "channel": channel,
            "text": text,
            "extra": extra or {},
        })
        idx += 1

    # --- 60 MALICIOUS SAMPLES (20 AZ, 20 RU, 20 EN) ---
    az_mal = [
        ("email", "From: \"Kapital Bank\" <alert@kapita1bank-verify.xyz>\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\nSubject: Tecili\n\nHörmətli müştəri, Kapital Bank hesabınızda şübhəli giriş aşkarlandı. 24 saat ərzində SMS kod və CVV daxil etməsəniz hesabınız bloklanacaq: https://kapitalbank.az.birbank-verify.xyz/login"),
        ("messages", "Azərpoçt: Bağlamanız gömrükdə saxlanılıb. Gömrük rüsumu 4 AZN ödəmək üçün dərhal keçid edin: https://azerpost-az-fee.xyz/pay"),
        ("messages", "ABB Bank Təhlükəsizlik Xidməti: Kartınızda icazəsiz əməliyyat qeydə alındı. Bloklanmanın qarşısını almaq üçün birdəfəlik SMS kodunuzu təsdiqləyin."),
        ("messages", "DGK SmartCustoms: Bəyannamə üzrə cərimə hesablanıb. Son xəbərdarlıq: 12 saat ərzində ödəniş etməsəniz məhkəmə icraatı başlayacaq: https://dgk-gov-pay.icu/auth"),
        ("messages", "Salam, tanış olaq? Səhvən yazdım. Gəl Telegram-da yazaq, dayım kripto platformasında garantili gəlir öyrədir."),
        ("messages", "e-Gov Dövlət Vergi Xidməti: 420 AZN vergi geri ödəməsi təsdiqləndi. Almaq üçün kart məlumatları və FIN kodunuzu daxil edin: https://egov-tax-refund.top/claim"),
        ("vishing", "Salam, mən Kapital Bank təhlükəsizlik şöbəsindən zəng edirəm. Xətdə qalın, telefonunuzda AnyDesk quraşdırın və gələn SMS kodu mənə deyin, əks halda kartınız bloklanacaq.", {"claimed_org": "Kapital Bank"}),
        ("bec", "İclasdayam danışa bilmirəm. Bu gün təcili ödəniş tapşırığı üçün yeni IBAN AZ11ABCD0000123456789012 hesabına köçürmə edin. Heç kimə deməyin, yalnız WhatsApp-da cavab verin.", {"sender_domain": "abb-bannk.az", "claimed_role": "CEO"}),
        ("messages", "PASHA Bank: Şifrənizi yeniləyin, əks halda hesabınız 24 saat ərzində məhdudlaşdırılacaq. Heç kimə deməyin: https://pashabank-login.xyz/reset"),
        ("messages", "Gündəlik qazanc 150 AZN! Evdən iş: videolara bəyən ataraq qazanın. Qeydiyyat üçün yalnız Telegram üzərindən yazın."),
        ("messages", "ASAN Imza təsdiqi: Hesabınıza şübhəli giriş cəhdi. Dərhal təsdiq kodu və şifrənizi daxil edin: https://asanimza-verify.club/login"),
        ("scareware", "Diqqət! Cihazınızda virus tapıldı. Texniki dəstəyə zəng edin +994501112233 və AnyDesk qoşun, əks halda bütün məlumatlar silinəcək."),
        ("sextortion", "Cihazınıza proqram yerləşdirdim və kameradan qeyd aldım. 48 saat ərzində Bitcoin göndərməsəniz bütün kontaktlarınıza göndərəcəyəm."),
        ("messages", "Wolt Kuryer: Çatdırılma ünvanını yeniləmək üçün kart CVV kodunuzu təsdiqləyin, əks halda sifariş ləğv olunacaq: https://wolt-az-check.xyz/card"),
        ("messages", "Azercell: Siz 5000 AZN pul mükafatı qazandınız! Mükafatı almaq üçün dərhal SMS kod və FIN kod göndərin."),
        ("email", "From: \"ASAN Xidmət\" <info@asan-xidmet-portal.xyz>\nAuthentication-Results: spf=fail; dmarc=fail\nSubject: Son xəbərdarlıq\n\nDərhal hesabınızı təsdiqləyin yoxsa cərimə tətbiq olunacaq: https://asan.gov.az.portal-check.xyz/auth"),
        ("messages", "Bakcell Təhlükəsizlik: Nömrəniz 24 saat ərzində ləğv ediləcək. Təcili şifrənizi yeniləyin: https://bakcell-support.online/verify"),
        ("messages", "Kripto investisiya fürsəti! Minlərlə istifadəçi artıq qazanır. Çıxarış üçün vergi ödənişi tələb olunur, dərhal ödəyin."),
        ("vishing", "Mən Dövlət Vergi Xidmətindən zəng edirəm. Cərimə yazılmaması üçün təhlükəsiz hesaba pul köçürməsi edin və xətdə qalın.", {"claimed_org": "Taxes.gov.az"}),
        ("messages", "Leobank: Şübhəli əməliyyat! Təcili olaraq birdəfəlik kod və PIN kodunuzu daxil edin: https://leobank-verify.cyou/otp"),
    ]

    ru_mal = [
        ("email", "From: \"Служба безопасности\" <alert@sber-verify-ru.xyz>\nAuthentication-Results: spf=fail; dmarc=fail\nSubject: Срочно подтвердите аккаунт\n\nПодозрительный вход! В течение 24 часов подтвердите вход и введите код из смс, иначе аккаунт будет заблокирован: https://microsoftonline.com.verify-ru.xyz/login"),
        ("messages", "Азерпочт: Ваша посылка задержана на таможне. Для оплаты пошлины перейдите по ссылке немедленно: https://azerpost-customs.xyz/pay"),
        ("messages", "Служба безопасности банка: обнаружен несанкционированный доступ. Срочно введите одноразовый пароль и CVV, никому не говорите."),
        ("messages", "Удаленная работа без опыта! Высокий доход от 200$ в день. Перейдем в Телеграм для регистрации."),
        ("messages", "Налоговая служба: Вам начислен возврат налога. Последнее предупреждение, срок истекает сегодня: https://taxes-refund-az.top/claim"),
        ("vishing", "Здравствуйте, служба безопасности Центрального банка. Не кладите трубку! Установите AnyDesk, продиктуйте смс-код и переведите средства на безопасный счет.", {"claimed_org": "Central Bank"}),
        ("bec", "Я на совещании, не могу говорить. Срочный счет по конфиденциальной сделке: смена реквизитов, новый IBAN AZ99BANK0000111122223333. Держите в секрете, ответьте только в WhatsApp.", {"sender_domain": "g00gle-exec.com", "claimed_role": "CEO"}),
        ("scareware", "Компьютер заблокирован! Обнаружен троян и утечка данных. Срочно позвоните в поддержку +79991112233 и запустите удаленный помощник."),
        ("sextortion", "Я записал вас на веб-камеру. Если не переведете Bitcoin в течение 48 часов, разошлю всем контактам."),
        ("messages", "Случайно написал, извините. Давайте перейдем в Telegram, я вам расскажу про торговую платформу и гарантированный доход."),
        ("messages", "Таможня: Для выпуска посылки требуется оплата пошлины. Осталось мало времени, перейдите по ссылке: https://customs-pay.cfd/check"),
        ("messages", "Крипто инвестиции: пассивный доход 300% в неделю! Ограниченное предложение, налог на вывод оплатите заранее."),
        ("email", "From: \"PayPal Security\" <support@paypa1-alert.xyz>\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\nSubject: Аккаунт приостановлен\n\nВаш аккаунт будет заморожен. Немедленно введите пароль: https://paypa1-alert.xyz/signin"),
        ("messages", "Подарок на таможне! Я военный врач, отправил вам посылку, оплатите доставку по ссылке срочно."),
        ("messages", "Техническая поддержка Telegram: ваш аккаунт скомпрометирован. В течение 12 часов подтвердите код из смс: https://telegram-security.icu/auth"),
        ("vishing", "Позвоните по номеру поддержки немедленно, чтобы отменить штраф и уголовную ответственность.", {"claimed_org": "Tax Service"}),
        ("messages", "Срочно! Срок истекает, введите ПИН и код из смс на сайте https://abb-bank-check.xyz/otp"),
        ("bec", "Как мы договаривались, оплатите инвойс сегодня на новый IBAN. Строго конфиденциально, никому не говорите.", {"sender_domain": "micros0ft-billing.xyz", "claimed_role": "CFO"}),
        ("messages", "Выигрыш 5000 USD! Получите бесплатный бонус, подтвердите карту и CVV прямо сейчас."),
        ("messages", "Немедленно подтвердите личность в течение 24 часов, иначе доступ будет заблокирован: https://egov-az-login.sbs/verify"),
    ]

    en_mal = [
        ("email", "From: \"Microsoft Security\" <alert@micros0ft-auth.xyz>\nAuthentication-Results: spf=fail; dkim=fail; dmarc=fail\nSubject: Immediate action required\n\nUnauthorized access detected. Within 24 hours verify your password or your account will be suspended: https://login.microsoftonline.com.verify-auth.xyz/oauth2"),
        ("email", "From: \"Chief Executive Officer\" <ceo@paypa1-corp.com>\nReply-To: <wire@protonmail.com>\nAuthentication-Results: spf=softfail; dmarc=fail\nSubject: Re: Urgent wire transfer\n\nI am in a meeting and can't talk. Process the urgent wire transfer for updated IBAN change today. Do not tell anyone and reply only on WhatsApp."),
        ("messages", "DHL Express: Your parcel delivery failed due to unpaid customs fee. Immediate action required: https://dhl-customs-track.xyz/pay"),
        ("messages", "Wrong number, sorry to bother! Let's talk on WhatsApp. My uncle teaches insider crypto liquidity mining with guaranteed returns."),
        ("messages", "PayPal Security: Suspicious activity detected. Confirm your OTP code and CVV within 12 hours or account will be permanently closed."),
        ("vishing", "This is Microsoft Security calling. Stay on the line, do not hang up, install AnyDesk, and transfer funds to a safe account or face legal action.", {"claimed_org": "Microsoft"}),
        ("bec", "Confidential acquisition matter: urgent vendor payment to new IBAN GB29NWBK60161331926819 before close of business. Keep this strictly confidential.", {"sender_domain": "amaz0n-vendor.xyz", "claimed_role": "CFO"}),
        ("scareware", "Windows Defender Alert: Trojan spyware alert! Your PC is infected and IP address compromised. Call Microsoft Support 1-800-555-0199 immediately and do not restart."),
        ("sextortion", "I installed Pegasus trojan on your device and recorded you via webcam split-screen video. Send Bitcoin to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh within 48 hours or I send to all your contacts."),
        ("messages", "Tax refund approved! Claim your unclaimed funds within 24 hours by entering your card number and PIN: https://gov-tax-claim.icu/form"),
        ("messages", "Part-time task job: earn $300 daily! Like videos and earn. Reply via Telegram for onboarding."),
        ("messages", "Withdrawal freeze: pay 15% tax to withdraw your USDT trading profits immediately before slot expires."),
        ("email", "From: \"Apple Support\" <noreply@app1e-verify.top>\nAuthentication-Results: spf=fail; dmarc=fail\nSubject: Final warning: Apple ID locked\n\nReset your password right away or lose iCloud access: https://app1e-verify.top/reset"),
        ("messages", "Kindly be advised that we regret to inform you of unforeseen discrepancies. Immediate action required: verify your credentials within 24 hours at https://google-check.cyou/login"),
        ("vishing", "Please call our callback desk and provide reference number 88412 and your one-time passcode to avoid audit penalty.", {"claimed_org": "Compliance"}),
        ("messages", "You won a complimentary voucher! Thousands of users already claimed. Verify your login and OTP code now."),
        ("bec", "Quick favor for me — I trust you personally. Process this urgent invoice remittance today and text me on WhatsApp, between us only.", {"sender_domain": "dhl-finance.xyz", "claimed_role": "Managing Director"}),
        ("messages", "Suspicious sign-in from unknown device. Enter your credentials and MFA code to avoid account deactivation: https://192.168.10.5/login"),
        ("messages", "Stuck at airport, my dear! Please send gift card code urgently and do not tell anyone."),
        ("email", "From: \"Google Workspace\" <admin@g00gle-security.site>\nAuthentication-Results: spf=none; dmarc=fail\nSubject: Security breach notice\n\nEnter your credentials within 2 hours to prevent termination: https://g00gle-security.site/oauth"),
    ]

    for ch, txt, *rest in az_mal:
        add(1, "AZ", ch, txt, rest[0] if rest else {})
    for ch, txt, *rest in ru_mal:
        add(1, "RU", ch, txt, rest[0] if rest else {})
    for ch, txt, *rest in en_mal:
        add(1, "EN", ch, txt, rest[0] if rest else {})

    # --- 60 LEGITIMATE SAMPLES (20 AZ, 20 RU, 20 EN) ---
    az_legit = [
        ("email", "From: \"GitHub\" <notifications@github.com>\nReply-To: <notifications@github.com>\nReturn-Path: <noreply@github.com>\nAuthentication-Results: spf=pass; dkim=pass header.d=github.com; dmarc=pass\nSubject: [caspcore/lurelens] PR #14 merged\n\nSalam komanda, #14 nömrəli dəyişiklik yoxlanıldı və əsas budağa birləşdirildi: https://github.com/github/docs"),
        ("messages", "Kapital Bank: Maaş kartınıza 1250 AZN mədaxil olundu. Balans: 1840 AZN. Rəsmi tətbiqdən baxa bilərsiniz."),
        ("messages", "Azərpoçt: AZ123456789AZ nömrəli bağlamanız 12 saylı poçt şöbəsinə çatdırılmışdır. İş saatları 09:00-18:00."),
        ("messages", "ABB: Aylıq çıxarış hazırdır. Mobil tətbiq daxilində Hesabatlar bölməsində baxa bilərsiniz."),
        ("messages", "Sabah saat 10:00-da konfrans zalında layihə iclası olacaq. Zəhmət olmasa təqdimat slaydlarını gətirin."),
        ("messages", "Wolt: Sifarişiniz çatdırıldı. Bizi seçdiyiniz üçün təşəkkür edirik."),
        ("messages", "Bolt: Səfər qəbzinin məbləği 6.40 AZN. Xidmətimizdən istifadə etdiyiniz üçün sağ olun."),
        ("messages", "Azercell: Aylıq tarif paketiniz uğurla yeniləndi. Qalıq internet: 14 GB."),
        ("messages", "PASHA Bank: Texniki profilaktika işləri bazar günü saat 02:00-04:00 aralığında aparılacaqdır."),
        ("messages", "Universitet kitabxanası: Götürdüyünüz kitabların qaytarılma tarixi gələn cümə günüdür."),
        ("vishing", "Salam, mən ofis meneceriyəm. Sabahki tədbir üçün konfrans zalında proyektorun işlək olub-olmadığını soruşmaq istəyirdim.", {"claimed_org": "Office Admin"}),
        ("bec", "Salam maliyyə şöbəsi, rüblük büdcə cədvəlini təqvim planına uyğun olaraq gələn çərşənbə gününə qədər paylaşa bilərsinizmi?", {"sender_domain": "company.az", "claimed_role": "Analyst"}),
        ("messages", "e-Gov: Sənəd qeydiyyata alındı. Statusu portaldakı şəxsi kabinetinizdən izləyə bilərsiniz."),
        ("messages", "Bakcell: Roaminq paketiniz aktivdir. Xoş səyahətlər arzulayırıq."),
        ("messages", "Nar: Balansınız 10 AZN artırıldı. Təşəkkür edirik."),
        ("messages", "Salam dostlar, həftəsonu görüşümüz saat 15:00-da mərkəzi parkda olacaq."),
        ("messages", "IT şöbəsi: Şəbəkə printerinin yeni driver versiyası daxili portalda yerləşdirilib."),
        ("email", "From: \"Kapital Bank\" <info@kapitalbank.az>\nReturn-Path: <bounce@kapitalbank.az>\nAuthentication-Results: spf=pass; dkim=pass header.d=kapitalbank.az; dmarc=pass\nSubject: Yeni filial açılışı\n\nHörmətli müştəri, şəhər mərkəzində yeni xidmət məntəqəmiz istifadəyə verildi: https://kapitalbank.az/az/branches"),
        ("messages", "Kursa qeydiyyatınız təsdiqləndi. Dərslər bazar ertəsi saat 19:00-da başlayır."),
        ("messages", "Hava proqnozu: Sabah Bakıda günəşli və mülayim hava gözlənilir."),
    ]

    ru_legit = [
        ("email", "From: \"GitHub\" <notifications@github.com>\nReturn-Path: <noreply@github.com>\nAuthentication-Results: spf=pass; dkim=pass header.d=github.com; dmarc=pass\nSubject: Обновление документации\n\nДобрый день, документация проекта обновлена в репозитории: https://github.com/github/docs"),
        ("messages", "Добрый день! Напоминаем, что еженедельная встреча команды состоится завтра в 11:00 в переговорной комнате."),
        ("messages", "Ваш заказ доставлен в пункт выдачи. График работы ежедневно с 10:00 до 20:00."),
        ("messages", "Плановые технические работы пройдут в воскресенье с 03:00 до 05:00."),
        ("messages", "Спасибо за участие в семинаре по информационной безопасности. Материалы доступны на внутреннем портале."),
        ("messages", "Аэропорт: регистрация на ваш рейс открывается за 3 часа до вылета."),
        ("messages", "Библиотека: срок возврата книги продлен еще на две недели."),
        ("messages", "HR-отдел: график отпусков на следующий квартал опубликован в корпоративной системе."),
        ("messages", "Привет! Пришли, пожалуйста, презентацию к пятничному докладу, когда будет удобно."),
        ("vishing", "Здравствуйте, это ресепшн. К вам пришел курьер с бумажными документами, вы сможете спуститься забрать их?", {"claimed_org": "Reception"}),
        ("bec", "Коллеги, направляю утвержденный отчет за прошлый месяц для архива бухгалтерии.", {"sender_domain": "company.ru", "claimed_role": "Accountant"}),
        ("messages", "Прогноз погоды на завтра: ясно, температура воздуха +18 градусов."),
        ("messages", "Ваш билет в театр забронирован. Начало спектакля в 19:30."),
        ("messages", "Обновление расписания занятий по курсу анализа данных загружено на учебный портал."),
        ("messages", "Доброе утро! Не забудьте про обед в 13:00 с коллегами."),
        ("messages", "Уведомление: ваш ежемесячный тариф мобильной связи успешно продлен."),
        ("messages", "Фитнес-клуб: групповая тренировка перенесена на четверг в 18:00."),
        ("messages", "Спасибо за обращение в службу поддержки. Ваш запрос закрыт по вашей просьбе."),
        ("messages", "Напоминание: конференция начинается через три дня, программа выслана ранее."),
        ("messages", "Служба доставки: курьер приедет сегодня в согласованный интервал с 14:00 до 17:00."),
    ]

    en_legit = [
        ("email", "From: \"GitHub\" <notifications@github.com>\nReply-To: <notifications@github.com>\nReturn-Path: <noreply@github.com>\nAuthentication-Results: spf=pass; dkim=pass header.d=github.com; dmarc=pass\nSubject: [caspcore/tracegraph] Pull Request #142 merged\n\nHello engineer, PR #142 passed all 42 unit tests and was merged into main: https://github.com/github/docs"),
        ("messages", "Hi team, the sprint retrospective notes are uploaded to the internal wiki for Thursday's review."),
        ("messages", "Reminder: our architecture sync starts at 10:00 AM tomorrow in Room B."),
        ("messages", "Your monthly cloud usage invoice for November is now available in the billing console."),
        ("messages", "Scheduled maintenance: internal CI runners will be upgraded this Sunday between 02:00 and 04:00 UTC."),
        ("messages", "Thanks for attending the workshop! Slides have been shared in the shared drive."),
        ("messages", "Calendar update: lunch with the engineering team has been moved to 12:30 PM."),
        ("messages", "Library notice: your reserved textbook is ready for pickup at the front desk."),
        ("messages", "Weather update: clear skies expected throughout the weekend."),
        ("vishing", "Hi, this is the front desk. Your registered parcel from the print shop arrived at reception.", {"claimed_org": "Reception"}),
        ("bec", "Hi finance team, attaching the standard quarterly expense spreadsheet for our internal audit archive.", {"sender_domain": "caspcore.az", "claimed_role": "Finance Analyst"}),
        ("messages", "Flight reminder: check-in is open for your morning departure. Have a safe trip."),
        ("messages", "Course update: lecture 6 slides and reading list are posted on the university portal."),
        ("messages", "Hey, let me know when you finish reviewing the pull request so we can tag the release."),
        ("messages", "Mobile plan notice: your monthly data allowance renewed normally."),
        ("messages", "Restaurant booking confirmed for 4 guests at 7:00 PM on Saturday."),
        ("email", "From: \"Google\" <no-reply@accounts.google.com>\nReturn-Path: <no-reply@accounts.google.com>\nAuthentication-Results: spf=pass; dkim=pass header.d=accounts.google.com; dmarc=pass\nSubject: Security summary\n\nReview your annual account recovery settings anytime at https://accounts.google.com/"),
        ("messages", "IT notice: updated VPN client documentation is available on the intranet."),
        ("messages", "Good morning! Coffee machine in kitchen 2 is back in service."),
        ("messages", "Conference registration confirmed. Badge pickup opens at 08:30 AM."),
    ]

    for ch, txt, *rest in az_legit:
        add(0, "AZ", ch, txt, rest[0] if rest else {})
    for ch, txt, *rest in ru_legit:
        add(0, "RU", ch, txt, rest[0] if rest else {})
    for ch, txt, *rest in en_legit:
        add(0, "EN", ch, txt, rest[0] if rest else {})

    with OUT_FILE.open("w", encoding="utf-8") as f:
        for s in samples:
            f.write(json.dumps(s, ensure_ascii=False) + "\n")
    return samples


if __name__ == "__main__":
    created = build_samples()
    print(f"Wrote {len(created)} labeled samples to {OUT_FILE}")
