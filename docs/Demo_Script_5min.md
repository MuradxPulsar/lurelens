# LureLens by CaspCore — 5 Dəqiqəlik Canlı Demo Ssenarisi

**Məqsəd:** Sərbəst işin müdafiəsi zamanı LureLens platformasının bütün əsas imkanlarını ardıcıl, sakit və aydın şəkildə 5 dəqiqəyə nümayiş etdirmək.

---

### 0:00 – 0:45 | Başlanğıc və İdarəetmə Paneli (`Overview`)
1. Masaüstündən **LureLens** tətbiqini açın (lokal mühərrik avtomatik işə düşür, `Engine online` yaşıl göstəricisini göstərin).
2. **Settings** bölməsinə klikləyin → **Mask sensitive PII by default** və **Strict offline mode** aktiv olduğunu qeyd edin.
3. **Sample data** siyahısından **"Azerbaijani Bank Phishing (.eml)"** qarşısındakı **Load** düyməsinə basın.

### 0:45 – 2:00 | 5 Qatlı E-poçt Analizi (`Email`)
1. Avtomatik açılan **Email** səhifəsində yuxarıda **Critical (100/100)** nəticəsini və **Confidence** göstəricisini göstərin.
2. **Qat 1 (Detection):** `SPF: fail`, `DMARC: fail`, `Reply-To` uyğunsuzluğu və `Relay path` (SMTP hop zənciri) cədvəlini göstərin.
3. **Qat 2 (Manipulation map):** **Cialdini Radar** diaqramında *Authority*, *Urgency*, *Fear* zirvələrini və **Highlighted text** bölməsində qırmızı/narıncı vurğulanmış Azərbaycan dili ifadələrini (*"24 saat ərzində"*, *"bloklanacaq"*, *"SMS kod"*) klikləyib izahını göstərin.
4. **Qat 4–5 (Playbook & Learning):** **"I entered a password"** / **"I gave info by phone"** budaqlarına keçin, **Verify-First** kod sözünü göstərin və aşağıda auto-yaradılmış **"Would you fall for it?"** sualını cavablandırın.

### 2:00 – 3:00 | Mesajlar, Quishing QR və Deepfake Protokolu
1. **Messages & Vishing** → **Messages** seçin, qısa bir **Azərpoçt / gömrük smişinq** nümunəsi yapışdırıb **Analyze** basın.
2. **Payload & QR** → **QR code** tabına keçin (`quishing_login_qr.png` yükləyib icra etmədən URL-in deşifrə edilməsini və `microsoftonline.com` alt-domen saxtakarlığını göstərin).
3. **Physical & Deepfake** → **Deepfake** tabında dürüst məhdudiyyət bildirişini və ikinci kanalla təsdiq suallarını göstərin; sonra **Found USB** və ya **Facility audit** tabını qısa göstərin.

### 3:00 – 4:15 | Kampaniya Korrelyasiyası, STIX 2.1 və Təlim
1. **Campaigns & IOCs** bölməsini açın: əlaqəli işlərin ortaq domen üzərindən **Campaign correlation graph** üzərində birləşməsini göstərin.
2. **CERT.az report** şablonunu yaradın və **STIX 2.1** ixrac düyməsini göstərin.
3. **Training & Library** bölməsində 17 hücum növü kitabxanasını və simulyatoru göstərin.

### 4:15 – 5:00 | Elmi Qiymətləndirmə və Nəticə
1. **Overview** → **Export dashboard PDF** və ya `eval/confusion_matrix.png` nəticələrini qeyd edin: **120 nümunə (AZ/RU/EN), 99.17% Accuracy, 100% Precision (0 yanlış pozitiv), 98.33% Recall, 99.16% F1**.
2. Çıxışı yekunlaşdırın: LureLens 100% lokal işləyir, həm texniki, həm də insan qatında müdafiə yaradır.
