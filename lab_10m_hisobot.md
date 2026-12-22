# LAB-10M — 2-toʻlqin eventi: tahlil va operatsionallashtirish hisoboti

* **Event raqami:** `#3`

* **Event Info:** `APT-Sandbagg3r · 2-toʻlqin (UZ-FIN-CERT hisoboti)`

* **`check.py` natijasi:** `12/12`

## 1–8-savollarga javoblar

**1. Freetext import natijalari va “vosita natijasi = dalil emas” tamoyili**
`sync-docs.example` va `zarafshon-kabel-uz.example` domenglari `filename`, `Global\SndBg-7731` esa `regkey` turiga tushdi; `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` qirqilib `Mozilla/5.0` (`url`) boʻlib qoldi, `DocuSign: shartnomani imzolang` (`email-subject`) esa umuman tanilmadi. MISP parseri `.example` ni standart IANA TLD roʻyxatida koʻrmagani uchun uni fayl kengaytmasiga oʻxshatib `filename` deb taxmin qildi. Bu avtomatik vosita faqat sintaksisga tayanishini, shuning uchun har bir natijani birlamchi manba bilan tekshirish shartligini koʻrsatadi.

**2. `to_ids` oʻchirilgan atributlar**

* `az.rahimov.ceo@gmail.example` (`email-src`): Hujumchi har bir phishing toʻlqinida joʻnatuvchi manzilini osongina almashtira oladi.

* `DocuSign: shartnomani imzolang` (`email-subject`): Odatiy ish yozishmalariga oʻxshash mavzu satri SIEM/IDS qoidasida koʻp yolgʻon alert beradi va oson oʻzgaradi.

* `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` (`user-agent`): Oddiy Windows brauzerlarining standart sarlavhasi boʻlgani uchun barcha qonuniy trafikda ommaviy yolgʻon alertlar keltirib chiqaradi.

**3. Tanlangan MITRE ATT&CK texnikalari va atribusiya**

* `macro doc` → **T1566.001** (*Spearphishing Attachment*)

* `loader DLL` → **T1574.001** (*DLL*)

* `nltest /domain_trusts` → **T1482** (*Domain Trust Discovery*)

* `browser credential theft` → **T1555.003** (*Credentials from Web Browsers*)

* `HTTPS beacon` → **T1071.001** (*Web Protocols*)

*APT-Sandbagg3r* oʻylab topilgan (fiktiv) nom boʻlgani uchun unga real `threat-actor` klasteri biriktirilmadi — tasdiqlanmagan atribusiya boshqa tahlilchilarni chalgʻitadi.

**4. Korrelyatsiyalar tahlili**
*APT-Sandbagg3r · 1-toʻlqin* (`203.0.113.66` orqali) razvedka jihatidan maʼnoli, chunki u ikki toʻlqin oʻrtasidagi umumiy infratuzilma ehtimolini koʻrsatadi. *Internet skaner shovqini - umumiy User-Agent* (`Mozilla/5.0...` orqali) esa shovqin, chunki bir xil standart User-Agent minglab mustaqil tizimlarda uchraydi.

**5. `203.0.113.66` orqali bogʻlash ishonchliligi**
Yolgʻiz bitta IP manzil ikki toʻlqinni bitta kampaniyaga bogʻlash uchun yetarli emas (**oʻrta-past ishonch**), chunki bu umumiy VPS yoki vaqtinchalik ijaraga olingan server boʻlishi mumkin. Ishonchni oshirish uchun umumiy malware hash’lari, bir xil mutex (`Global\SndBg-7731`), oʻxshash C2 URI tuzilmasi, TLS sertifikati yoki TTP zanjiri kabi qoʻshimcha dalillar kerak.

**6. Publish huquqi va SOC nazorati**
*User* rolida publish huquqi yoʻq, chunki publish eventni hamjamiyatga/sync tugunlariga chiqarib yuboradi. Real SOC’da publish’dan oldin katta tahlilchi/CTI rahbari (**Publisher**) ichki maʼlumotlar sanitizatsiyasini, **TLP** va **Distribution** sozlamalarini, `to_ids` bayroqlari sifatini hamda ulashish ruxsati/litsenziyasini tekshiradi.

**7. STIX 2 eksporti (`misp.event.3.json`)**
Faylda **8 ta `indicator`** va **10 ta `observed-data`** obyekti mavjud: `to_ids` yoqilgan 8 ta atribut uchun ham `indicator`, ham `observed-data` yaratilgan, `to_ids` oʻchirilgan `email-src` va `email-subject` esa faqat `observed-data` koʻrinishida chiqqan.
`198.51.100.77` patterni: `[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '198.51.100.77']`.

**8. User-Agent eksporti (STIX 2 va Suricata)**
`User-Agent` STIX faylida **`x-misp-attribute`** obyekt turida chiqdi va Suricata qoidalari (`misp.event.3.txt`) orasida **yoʻq**. Agar 4-qadamda `to_ids` oʻchirilmaganida, u detection qoidasiga aylanib, tarmoqdagi oddiy Windows brauzer soʻrovlarida ommaviy yolgʻon alertlar chiqarardi.

## Sherik (UZ-FIN-CERT) ga qaytariladigan izoh

Hisobotingizdagi 3 ta indikatorning `to_ids` qiymatini `false` ga tushirdik: `az.rahimov.ceo@gmail.example` (oson almashtiriladigan joʻnatuvchi manzili), `DocuSign: shartnomani imzolang` (odatiy ish xatlariga oʻxshash mavzu satri) va `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` (standart brauzer User-Agent’i). Ularni faol SIEM/IDS qoidalariga kiritish detection sifatini pasaytirib, koʻplab yolgʻon alertlarga sabab boʻladi; shu bois ularni faqat kontekst (`observed-data`) sifatida saqlashni tavsiya qilamiz.