# ChainLog v1 — Güvenlik ve Mantık Denetimi (2026-12-15)

Bu belge, v1 prototipinin (AES anahtarı diskte, PoW + Ed25519, tek `ledger.json`) denetim
sonuçlarını ve v2'de her bulgunun nasıl kapatıldığını kayıt altına alır.
**[D]** = çalıştırılarak doğrulanmış bulgu.

## Kritik güvenlik / bütünlük açıkları

| # | Bulgu | v2'deki çözüm |
|---|---|---|
| 1 | **[D]** Merkle "son düğümü kopyala" kuralı (CVE-2012-2459): tek sayılı bloğa son kaydın kopyası eklenince zincir hâlâ geçerli. | RFC 6962 Merkle ağacı (kopyalama yok) + başlıkta `first_seq`/`record_count` + global ardışık `seq` kontrolü. |
| 2 | **[D]** Zincir sonundan blok silme (kuyruk kesme) tespit edilmiyor. | İmzalı `checkpoint.json` (yükseklik, head hash, next_seq) + dışa aktarılabilir checkpoint ve `--trusted-checkpoint` ile çevrimdışı doğrulama. |
| 3 | Ed25519 özel anahtarı + AES anahtarı + "sabit" genel anahtar defterle aynı klasörde düz metin → imza, disk yazma yetkili saldırgana karşı koruma sağlamıyor. | İmza anahtarı scrypt ile parola-şifreli; parola diskte yok. Çevrimdışı doğrulayıcı genel anahtarı `--pubkey` ile bant dışı alır. |
| 4 | **[D]** `verify_chain` bellekteki durumu doğruluyor, diski değil; sonraki kayıt diske yazınca kurcalama izi siliniyor. | Doğrulama her zaman diskten okur; depolama append-only (blok başına dosya, `pending.jsonl` ekleme) → kanıt üzerine yazılmaz; bozuk zincirde mühürleme reddedilir (fail-closed). |
| 5 | **[D]** Bekleyen (mempool) kayıtlar korunmuyor; diskte silinip sonra imzalanarak "aklanabiliyor". | Her kayıt alındığı anda Ed25519 ile imzalanır ve global `seq` alır; boşluk/tekrar/sıra bozukluğu yakalanır. |
| 6 | Kimlik doğrulama yok; `/api/info` AES anahtarını döndürüyor; gövdesiz POST'lar CSRF'e açık (herhangi bir site defteri sıfırlayabilir). | Rol tabanlı Bearer token (ingestor/auditor/admin), token hash'leri HMAC korumalı; özel başlık preflight gerektirir; CSP ve güvenlik başlıkları; sıfırlama/tamper yalnızca demo modunda. |

## Mantık hataları

| # | Bulgu | v2'deki çözüm |
|---|---|---|
| 7 | **[D]** `keys.json` silinirse sessizce yeni anahtar üretiliyor → eski loglar kalıcı olarak okunamaz. | Defter varken anahtar yoksa sunucu açık hatayla durur; anahtar üretimi yalnızca `init` komutuyla. |
| 8 | **[D]** Kurcalanmış zincire mühürleme yapılabiliyor; restore'da gerçek bloklar kayboluyor, sahte blok "aklanıyor". | Mühürleme öncesi tam doğrulama; bozuksa reddedilir. |
| 9 | **[D]** Restore, mühürlenmemiş logları siliyor. | Demo snapshot'ı her başarılı değişiklikten sonra alınır (pending dahil). |
| 10 | Restore, snapshot'ı doğrulamadan diske yazıyor. | Snapshot önce geçici yerde doğrulanır, sonra yerine konur. |
| 11 | **[D]** `difficulty` defterden okunmuyor; doğrulama zorluğu bloğun kendisinden alıyor (difficulty=0 ile PoW boşa düşer). | PoW kaldırıldı (tek düğümde güvenlik katkısı yok, bkz. tasarım notları). |
| 12 | Zaman damgası monotonluğu / `ingested_at ≤ blok zamanı` kontrolü yok. | Eklendi. |
| 13 | Dosya yazımları atomik değil. | Geçici dosya + `os.replace` + fsync. |
| 14 | `api.py` modül seviyesinde `create_app()` → import bile `data/` ve anahtar oluşturuyor. | Uygulama fabrikası; `run.py` içinde oluşturuluyor. |
| 15 | Arayüz: tamper sonrası şifre çözme önbelleği temizlenmiyor; bozuk kayıt "doğrulandı" görünüyor. | Her yeniden yüklemede önbellek temizlenir. |
| 16 | Sınırsız `metadata` / mempool, her logda tüm defterin yeniden yazılması, `reload=True`. | Boyut sınırları, append-only depolama, reload kapalı. |

## Tasarım notları ("bu böyle yapılmaz" maddeleri)

- **Sunucu, okuduğu logları çözebilmemeli.** v1'de AES anahtarı sunucudaydı ve API'den dönüyordu.
  v2'de loglar denetçinin X25519 **genel** anahtarına şifrelenir (ECIES: X25519 + HKDF-SHA256 +
  AES-256-GCM). Çözme anahtarı sunucuda hiç bulunmaz; denetçi çevrimdışı (CLI) ya da tarayıcıda
  (WebCrypto, anahtar sunucuya gitmez) çözer. Sunucu ele geçirilse bile geçmiş loglar okunamaz.
- **Tek düğümde Proof-of-Work güvenlik sağlamaz**; saldırgan aynı işi yapabilir. Asıl koruma
  imza + dışa çıpalanmış checkpoint'tir. PoW kaldırıldı.
- **Yalnızca yerel önlemlerle eski checkpoint'in geri oynatılması (rollback) engellenemez.**
  Kuyruk kesmeye karşı tam koruma için checkpoint düzenli olarak harici bir tanığa
  (başka sunucu, WORM depolama, RFC 3161 TSA) gönderilmelidir.
- **Açık kalan üstveri:** `seq`, `ingested_at`, kayıt sayısı ve (dolgulu) boyut sınıfı görünür.
  Kaynak/seviye artık şifreli; düz metin "hint" alanları kaldırıldı.
- **Kaynakta düz metin:** loglar üretildikleri makinede şifrelenmeden önce düz metindir;
  taşıma için TLS veya istemci tarafı şifreleme gerekir.

## v2.1 eklemeleri (2026-12-15)

v2 değerlendirmesindeki eksikler ve kapatılma biçimleri:

| # | Eksik | v2.1 çözümü |
|---|---|---|
| A1 | Log, üretildiği makineden sunucuya kadar düz metin | Agent logu **kaynakta** denetçi anahtarına şifreler ve kendi Ed25519 anahtarıyla imzalar (v3 kayıt). Sunucu içeriği hiç görmez. |
| A2 | Ele geçirilmiş sunucu log uydurabilir / silebilir | Agent imzası + agent başına kesintisiz `agent_seq`: sahte agent kaydı ve sessiz silme doğrulamada yakalanır (testlerle kanıtlı). Agent imzalı makbuzları yerelde saklar. |
| A3 | Arama yok | `search`: denetçi makinesinde artımlı, şifreli yerel indeks. Sunucuda içerik araması bilinçli olarak yok. |
| A4 | Token iptali, anahtar rotasyonu, saklama yok | `token revoke`, süreli token; `rotate-signing` (eski anahtarla imzalı geçiş zinciri), `rotate-auditor` (kripto-imha imkânı); `archive` + `verify-archive` (imzalı arşiv çapası). |
| A5 | Her mühürlemede O(n) tam doğrulama, tüm zinciri döndüren API | İçerik özetli doğrulama önbelleği; `/api/chain` sayfalı. |
| A6 | Zaman damgaları yalnızca sunucu saatine bağlı | Monoton saat (geri sıçramada yazma reddi), agent–sunucu saat farkı sınırı, gelecek tarihli damga tespiti. |

v2.1 geliştirmesi sırasında bulunup düzeltilen hatalar:

- **Maskeleme açığı:** `Authorization: Bearer <token>` satırında genel `anahtar=değer` kuralı yalnızca
  "Bearer" kelimesini maskeliyor, token açıkta kalıyordu. Bearer kuralı önce uygulanacak şekilde düzeltildi.
- **Dosya rotasyon yanlış alarmı:** dosyanın ilk 64 baytının parmak izi, küçük dosyaya ekleme yapılınca
  değişiyor ve dosya baştan (tekrar) okunuyordu. Parmak izi uzunluğu kayıt anında sabitlendi.
- **Token dosyası değişikliğinin mtime ile algılanması:** Windows'ta zaman damgası çözünürlüğü kaba
  olduğundan değişiklik kaçabiliyordu; içerik özeti ile algılamaya geçildi.

Bu bölümün devamı ve kalan sınırlamalar için: [DOCS.md §9](DOCS.md).
