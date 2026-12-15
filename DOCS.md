# ChainLog v2.1 — Teknik Mimari

> Bu belge bir geliştiriciye veya yapay zeka asistanına projeyi devretmek için yazılmıştır.
> Önceliklerin sırası: **1) gizlilik**, **2) bütünlük / kurcalama kanıtı**, 3) kullanılabilirlik.
> v1 denetimi ve her bulgunun çözümü: [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

## 1. Tehdit modeli

| Saldırgan | Korunan | Nasıl |
|---|---|---|
| Diski **okuyabilen** (yedek sızıntısı, çalınan disk, meraklı yönetici) | Log içeriği | Diskte çözme anahtarı yok; imza anahtarı parolayla sarılı; agent sırları DPAPI ile korunur. |
| Diske **yazabilen** | Değiştirme / silme / ekleme / sıralama / kuyruk kesme | Kayıt + blok + checkpoint imzaları, `seq`, Merkle, zincir bağı, harici checkpoint. |
| Sunucuyu **canlıyken ele geçiren** | Geçmiş logların gizliliği; **agent loglarının içeriği** | Sunucu hiçbir zaman çözemez; agent logları zaten kaynakta şifreli gelir. |
| Sunucuyu canlıyken ele geçiren | Agent loglarının bütünlüğü | Agent imzası + agent başına kesintisiz sıra: sunucu agent adına log **uyduramaz** ve agent logunu **sessizce düşüremez**. |
| Ağdaki saldırgan | Token, meta veri | Agent uzak sunucuya yalnızca `https://` ile bağlanır; makbuzlar sabitlenmiş anahtarla doğrulanır. |
| Tarayıcıdaki saldırgan | API | Bearer token + roller, CSRF'e kapalı tasarım, CSP, Host kontrolü. |

## 2. Dosya yapısı

```text
chainlog/
  crypto.py     ECIES (X25519+HKDF+AES-GCM), Ed25519 (alan ayrımlı), dolgu, scrypt/PBKDF2 sarma
  merkle.py     RFC 6962 ağaç + RFC 9162 kapsama kanıtı doğrulaması
  models.py     Pydantic şemaları (LogInput, EncryptedRecord v2/v3, AgentEnvelope, KeyTransition, ArchiveAnchor…)
  records.py    Özet/imza mesajlarının ve AAD'lerin tek kaynağı
  schedule.py   İmza anahtarı rotasyon zinciri (kök anahtardan güncel anahtara)
  storage.py    Append-only düzen, atomik yazma, sunucu kilidi
  keyring.py    Anahtarlar, denetçi anahtar dosyası, HMAC korumalı token deposu ve agent kayıt defteri
  verifier.py   Bağımsız, salt-okunur, DİSKTEN doğrulayıcı (yalnızca kök genel anahtar ister) + artımlı önbellek
  ledger.py     Sunucu motoru: ingest, agent zarfı kabulü, seal, monoton saat, checkpoint, kanıtlar
  admin.py      Çevrimdışı yönetim: imza/denetçi anahtarı rotasyonu, arşivleme
  search.py     Denetçi tarafı şifreli yerel indeks ve sorgu
  agent/        Log toplayıcı: config, sources (dosya / Windows olay günlüğü / journald), redact, protect (DPAPI), core
  demo.py       Kurcalama laboratuvarı (yalnızca --demo)
  api.py        FastAPI uygulama fabrikası, roller, güvenlik başlıkları, otomatik mühürleme
  cli.py        Tüm komutlar
static/         Panel (CSP uyumlu; WebCrypto ile tarayıcıda çözme ve kanıt doğrulama; v2 ve v3 kayıtları)
tests/          62 test: crypto/Merkle, defter güvenliği (v1 regresyonları), API, v2.1 özellikleri
```

Veri klasörü:

```text
data/
  keyring.json         kök + güncel imza genel anahtarı, rotasyon zinciri (signing_history), scrypt ile
                       sarılmış güncel imza özel anahtarı, denetçi genel anahtarı + geçmişi + imzalı bağ
  auth.json            token SHA-256 özetleri (+ oluşturma/bitiş/iptal) + HMAC
  agents.json          agent genel anahtarları; her kayıt sunucu anahtarıyla İMZALI (+ HMAC)
  checkpoint.json      imzalı son durum
  archive_anchor.json  (varsa) arşive taşınan blokların imzalı özeti
  pending.jsonl        mühürlenmemiş imzalı şifreli kayıtlar (sona ekleme)
  blocks/NNNNNNNN.json her blok bir kez yazılır
  .server.lock         sunucu çalışırken (rotasyon/arşiv bu sırada reddedilir)
```

Denetçi anahtar dosyaları ve arama indeksi veri klasörünün **dışına** yazılır (içine yazma reddedilir).

## 3. Kriptografi

### 3.1 Log şifreleme (ECIES)
1. Geçici X25519 anahtar çifti `e`, paylaşılan sır `X25519(e, A_pub)`.
2. `k = HKDF-SHA256(ikm=paylaşılan, salt=e_pub‖A_pub, info="chainlog/v2/record")`.
3. `ct = AES-256-GCM(k, nonce=rand96, pt=pad256(canonical_json(LogInput)), aad)`.
4. AAD kaydın türüne göre:
   - **v2** (sunucu şifreler, `POST /api/logs`): `"chainlog/v2|{seq}|{ingested_at}|{kid}"`
   - **v3** (agent KAYNAKTA şifreler): `"chainlog/v3/agent|{agent_id}|{agent_seq}|{kid}"` — agent global
     `seq`'i bilemeyeceği için şifreli metni kendi sırasına bağlar.

### 3.2 İmzalar (Ed25519, alan ayrımlı)
| Ne | Kim imzalar | Mesaj |
|---|---|---|
| Kayıt | sunucu | `record-sig ‖ SHA256(canonical{v,seq,ingested_at,kid,epk,nonce,ct[,agent alanları]})` |
| Agent zarfı | **agent** | `agent-envelope ‖ canonical{v,agent_id,agent_seq,sent_at,kid,epk,nonce,ct}` |
| Blok | sunucu | `block-sig ‖ SHA256(canonical(header))` |
| Checkpoint | sunucu | `checkpoint-sig ‖ canonical(checkpoint − sig)` |
| Makbuz | sunucu | `receipt ‖ canonical{agent_id,agent_seq,seq,record_hash,ingested_at}` |
| Agent kaydı / iptali | sunucu | `agent-registration ‖ canonical{…}` |
| Anahtar rotasyonu | eski **ve** yeni anahtar | `signing-key-rotation ‖ canonical(geçiş − imzalar)` |
| Arşiv çapası | sunucu | `archive-anchor ‖ canonical(çapa − imza)` |
| Anahtar bağı | sunucu | `key-binding ‖ canonical{signing_pub, auditor_pub}` |

Doğrulayıcı imzaları her zaman **yeniden hesaplanan** özet üzerinden kontrol eder.

### 3.3 Anahtarların saklanması
- Sunucu imza anahtarı: `scrypt(n=2^17, r=8, p=1)` + AES-256-GCM; parola diskte yok.
- Denetçi özel anahtarı: `PBKDF2-SHA256 (600.000 tur)` + AES-256-GCM (tarayıcı WebCrypto uyumlu).
- Agent imza anahtarı ve token: Windows'ta **DPAPI** (kullanıcı veya `machine_scope` ile makine kapsamı);
  diğer sistemlerde 0600 izinli dosya. Yapılandırma dosyasında sır yoktur.
- Arama indeksi: denetçi özel anahtarından HKDF ile türetilen anahtarla AES-256-GCM (gzip'li JSON).

### 3.4 Merkle
RFC 6962, düğüm kopyalama yok (CVE-2012-2459 kapalı).

## 4. Log toplayıcı agent

### 4.1 Modlar
| Mod | Ne toplar | Kural |
|---|---|---|
| `app` | Yalnızca bir uygulama: log dosyaları (glob), Windows `Application` kanalında belirli **sağlayıcılar**, belirli **systemd unit**'leri | Geniş sistem kanalları reddedilir (en az veri ilkesi). En az bir uygulama kaynağı zorunlu. |
| `system` | Windows `System`/`Application`/`Security` kanalları (Security yönetici ister) veya journald; isteğe bağlı dosyalar | `min_level` ile filtre. |

### 4.2 Akış
```text
kaynak → maskeleme → LogInput doğrulama/kırpma → ECIES(denetçi) → agent imzası
       → şifreli kuyruk (fsync) → imleç ilerler → POST /api/agent/ingest
       → makbuz doğrulama (record_hash yeniden hesaplanır + sunucu imzası) → kuyruktan silinir
```
- **En az bir kez teslim**: imleç yalnızca olay kuyruğa yazıldıktan sonra ilerler; kuyruk satırı imleç
  anlık görüntüsünü taşır, çökme sonrası oradan devam edilir. Sunucu kapalıyken kuyruk büyür
  (`spool_max_mb`); sınırda okuma durur, imleç ilerlemez → kaynak logu saklıyorsa kayıp olmaz.
- **İdempotent yeniden gönderim**: son kabul edilen zarf tekrar gelirse sunucu aynı makbuzu döner.
- **Maskeleme (şifrelemeden önce)**: `password=`, `token:`, `Authorization: Bearer …`, ChainLog token'ları,
  özel anahtar blokları, AWS anahtarları, Luhn kontrolünden geçen kart numaraları; ek regex eklenebilir.
- **İz silme tespiti**: Windows `1102`/`104` (günlük temizlendi) CRITICAL işaretlenir; kayıt numarası
  geriye giderse agent `LOG_RESET_DETECTED` olayı üretir.
- **Kalp atışı**: `AGENT_START` / `AGENT_HEARTBEAT` / `AGENT_STOP`; agent'ın susturulması defterde
  zaman boşluğu olarak görünür.
- **Sabitlemeler**: agent sunucunun KÖK imza anahtarını ve denetçi genel anahtarını yapılandırmada sabitler.
  Sunucu farklı bir kök gösterirse agent durur. Denetçi anahtarı sunucudan alınmaz (ele geçirilmiş sunucu
  agent'ı kendi anahtarına şifrelemeye yönlendiremez); rotasyonda yapılandırma güncellenir, agent uyarır.
- **Ağ**: uzak sunucuya düz `http://` reddedilir; `ca_file` ile özel CA desteklenir.

### 4.3 Sunucu tarafı kontroller (`Ledger.ingest_envelope`)
Token ↔ agent_id eşleşmesi, kayıtlı ve iptal edilmemiş agent, agent imzası, bilinen denetçi `kid`'i,
`agent_seq == beklenen` (boşluk → 409 `gap`, tekrar → 409 `duplicate` veya idempotent makbuz),
saat sapması ≤ `--max-skew` (varsayılan 300 sn).

## 5. Doğrulama (`verifier.verify_store`)

Blok başına kontroller: `sequence`, `previous_hash_link`, `record_hashes`, `record_signatures`,
`agent_signatures`, `agent_sequence`, `merkle_root`, `block_hash`, `block_signature`, `timestamps`.
Ayrıca bekleyen kayıtlar, checkpoint (imza, kuyruk kesme, baş eşleşmesi), isteğe bağlı harici checkpoint,
anahtar rotasyon zinciri, agent kayıt imzaları ve arşiv çapası.

- **Anahtar seçimi**: blok indeksi / kayıt `seq`'ine göre rotasyon takviminden. Rotasyondan sonra eski
  anahtarla imzalanmış blok **geçersizdir** (eski anahtar çalınsa bile sonraki blokları sahteleyemez).
- **Agent sırası**: her agent için `agent_seq` 0'dan kesintisiz artmalı (bloklar ve bekleyenler boyunca).
- **Zaman**: kayıt zamanları `seq` boyunca azalmaz; blok zamanları artar; doğrulayıcının saatine göre
  5 dakikadan fazla **gelecekte** olan zaman damgası ihlaldir.
- **Artımlı doğrulama**: sunucu blok dosyasının SHA-256 özetini önbellek anahtarı yapar; değişmemiş
  bloğun imza/Merkle kontrolleri tekrarlanmaz. Anahtar içeriktir (mtime değil): dosya değişirse özet
  değişir. Rotasyon veya agent kaydı değişirse önbellek bağlamı da değişir. Bağlamsal kontroller
  (zincir bağı, sıra, checkpoint) her seferinde yapılır.

## 6. Yazma akışı

- **ingest (v2)**: monoton zaman → şifrele → imzala → `pending.jsonl` sonuna ekle (fsync) → checkpoint.
- **ingest_envelope (v3)**: kontroller (§4.3) → sunucu imzası → ekle → imzalı makbuz.
- **seal**: defteri doğrula (önbellekli) → bozuksa `409` → bloğu yeni dosyaya yaz → pending'i atomik
  yeniden yaz → checkpoint.
- **Monoton saat**: sunucu saati ≤2 sn geri giderse son zamana yapışılır; daha fazlası `ClockError`
  (yazma 503 ile reddedilir; agent'lar kuyrukta bekletir). Zaman damgaları geriye gitmez.

## 7. Yönetim işlemleri (sunucu kapalıyken)

| Komut | Ne yapar |
|---|---|
| `rotate-signing` | Bekleyenleri eski anahtarla mühürler, yeni anahtarı üretir, geçişi eski+yeni anahtarla imzalar, `auth.json`/`agents.json` HMAC'ini yeniler, yeni checkpoint yazar, doğrular. Eski özel anahtar diskte kalmaz. |
| `rotate-auditor` | Yeni denetçi anahtar dosyası üretir (veri klasörü dışına), eski genel anahtarı geçmişe alır. Eski loglar eski dosyayla çözülür; eski dosyayı yok etmek **kripto-imha**dır. |
| `archive` | `--through-block N` veya `--older-than-days D`: blokları ayrı klasöre kopyalar (manifest + yalnızca genel anahtarlar + önceki çapa), kapanış çapasını imzalar, arşivi doğrular, sonra veri klasöründen siler ve imzalı çapa bırakır. Hata olursa geri alır. Zincir başı her zaman diskte kalır. |
| `verify-archive` | Arşiv klasörünü bağımsız doğrular (manifest, çapalar, imzalar). |

## 8. REST API

Roller: `agent < ingestor < auditor < admin`. Agent token'ı yalnızca agent uç noktalarını ve yalnızca
kendi `agent_id`'si için kullanabilir.

| Metot | Yol | Rol | Açıklama |
|---|---|---|---|
| GET | `/api/health` | — | Canlılık |
| GET | `/api/whoami` | ingestor | Rol |
| GET | `/api/info` | auditor | Genel anahtarlar, algoritmalar, saat durumu |
| POST | `/api/logs` | ingestor | Sunucu tarafı şifreleme (v2) → makbuz |
| GET | `/api/agent/config` | agent | Beklenen `agent_seq`, kök anahtar + rotasyon zinciri, güncel denetçi kid'i |
| POST | `/api/agent/ingest` | agent | En çok 200 zarf → imzalı makbuzlar |
| POST | `/api/blocks/seal` | admin | Mühürle (bozuk defterde 409) |
| GET | `/api/chain?limit=&before=` | auditor | **Sayfalı** şifreli bloklar + bekleyenler + rapor |
| GET | `/api/verify` | auditor | Doğrulama raporu |
| GET | `/api/checkpoint` | auditor | İmzalı checkpoint |
| GET | `/api/blocks/{i}/proof/{seq}` | auditor | RFC 6962 kapsama kanıtı |
| GET/DELETE | `/api/tokens[/{id}]` | admin | Token listesi (özetsiz) / iptal |
| GET/POST/DELETE | `/api/agents[/{id}]` | admin | Agent listesi / kayıt (+ token) / iptal |
| POST | `/api/demo/*` | admin | **Yalnızca `--demo`** |

Token ve agent değişiklikleri (CLI ile yapılsa bile) çalışan sunucu tarafından dosya içeriği özetiyle
algılanır. `auth.json`/`agents.json` HMAC'i bozulursa sunucu tüm kimlik doğrulamayı reddeder (fail-closed).

## 9. Bilinen sınırlamalar ve dürüst uyarılar

1. **Canlı sunucu ele geçirilirse** sunucu tarafında şifrelenen (v2) loglar o süre boyunca görülebilir ve
   sunucu kendi adına sahte v2 kaydı imzalayabilir. Agent (v3) logları bundan korunur: içerik görülmez,
   sahtelenemez, sessizce düşürülemez. Ama sunucu yeni zarfları **kabul etmeyebilir** (agent bunu biriken
   kuyruk ve eksik makbuz olarak görür).
2. **Geri alma (rollback)** yalnızca yerel önlemlerle engellenemez; checkpoint'in harici bir tanığa
   gönderilmesi gerekir. Agent'ların sakladığı makbuzlar da bir tür harici tanıktır: makbuzu olan kayıt
   defterde yoksa geri alma kanıtlanır.
3. **Açık kalan üstveri**: `seq`, zamanlar, kayıt sayısı, 256 baytlık boyut sınıfı; v3'te ayrıca opak
   `agent_id` ve `agent_seq`.
4. **Agent makinesi ele geçirilirse** o makinenin gelecekteki logları sahtelenebilir veya durdurulabilir
   (durma kalp atışı boşluğu olarak görünür). Geçmiş loglar değiştirilemez.
5. **Kişisel veri**: maskeleme sırları hedefler; e-posta, IP gibi kişisel veriler varsayılan olarak
   maskelenmez (denetim için gerekli olabilir). Gerekirse `[redact].patterns` ile ekleyin.
6. **Anahtar kaybı = veri kaybı**: denetçi anahtar dosyası veya parolası kaybolursa ilgili loglar okunamaz.
7. **Saat**: sunucu saati kontrol edilir (monoton + agent saatleriyle karşılaştırma + gelecek kontrolü)
   ama zamanın doğruluğu kriptografik olarak kanıtlanmaz; bunun için RFC 3161 zaman damgası gerekir.
8. **Eşzamanlı yönetim**: sunucu açıkken CLI ile token/agent değiştirmek desteklenir; aynı anda API
   üzerinden de değişiklik yapılırsa son yazan kazanır.
9. **Windows günlük kodlaması**: `wevtutil` çıktısı sistemin ANSI kod sayfasındadır; bu kod sayfasında
   olmayan karakterler `?` olarak gelebilir.

## 10. Sonraki adımlar

1. **Harici tanık / zaman damgası**: checkpoint'in otomatik olarak ikinci bir düğüme, WORM depolamaya,
   özel bir Git deposuna veya RFC 3161 TSA'ya gönderilmesi (geri almayı ve zamanı kanıtlar).
2. İmza anahtarı için HSM/TPM/OS anahtar deposu.
3. Çoklu denetçi (ör. 2-of-3 eşik şifreleme) ve Shamir ile anahtar yedeği.
4. Agent'ı Windows servisi / systemd unit olarak kurma betikleri.
5. İstek hız sınırlama.
