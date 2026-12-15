# ChainLog — Gizlilik Öncelikli, Kurcalamaya Dayanıklı Log Defteri

[![tests](https://github.com/NGlory7/ChainLog/actions/workflows/tests.yml/badge.svg)](https://github.com/NGlory7/ChainLog/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![crypto](https://img.shields.io/badge/crypto-X25519%20%C2%B7%20AES--256--GCM%20%C2%B7%20Ed25519-informational)

> **EN:** ChainLog is an end-to-end encrypted, tamper-evident log ledger. Agents encrypt logs at the
> source to an offline auditor key and sign them; the server stores signed, Merkle-hashed, hash-chained
> blocks it **cannot read**, cannot forge agent logs into, and cannot silently drop agent logs from.
> Verification needs only a pinned public key. Documentation is in Turkish.

Sistem ve uygulama loglarını **kaynağında şifreleyen**, **imzalı ve zincirlenmiş** bir defterde saklayan,
kurcalandığında kanıt bırakan bir log altyapısı.

- **Kimse yolda veya sunucuda logu okuyamaz.** Agent her logu denetçinin X25519 *genel* anahtarına
  kaynağında şifreler (ECIES: X25519 + HKDF-SHA256 + AES-256-GCM). Sunucu, ağ ve kuyruk dosyaları yalnızca
  şifreli metin görür. Çözme anahtarı çevrimdışı denetçidedir (CLI ya da tarayıcıda WebCrypto).
- **Sunucu agent adına log uyduramaz ve agent logunu sessizce silemez.** Her zarf agent'ın Ed25519
  anahtarıyla imzalanır; doğrulayıcı agent başına kesintisiz sırayı denetler.
- **Değişiklik kanıtı**: kayıt, blok ve checkpoint imzaları, RFC 6962 Merkle kökleri, zincir bağı,
  kuyruk kesme tespiti, monoton saat. Doğrulama yalnızca kök genel anahtarla, sunucuya güvenmeden yapılır.
- **Gizli bilgi maskeleme**: parola/token/kart numarası şifrelemeden **önce** agent üzerinde maskelenir.
- **İşletim**: token iptali ve süresi, imza ve denetçi anahtarı rotasyonu, saklama süresine göre arşiv,
  denetçi tarafında şifreli indeksle arama, artımlı doğrulama.

Mimari: [DOCS.md](DOCS.md) · v1 denetimi ve çözümleri: [SECURITY_AUDIT.md](SECURITY_AUDIT.md)

```text
 [uygulama / Windows olay günlüğü / journald]
        │  maskele → şifrele (denetçi genel anahtarı) → imzala (agent anahtarı)
        ▼
   chainlog agent ── şifreli kuyruk ──https──▶ chainlog serve ──▶ imzalı bloklar + checkpoint
                                                    │                     │
                       imzalı makbuz ◀──────────────┘          verify (yalnızca kök genel anahtar)
                                                                decrypt / search (çevrimdışı denetçi anahtarı)
```

## Hızlı başlangıç

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# 1) Sunucu: anahtarlar, genesis, token'lar (iki parola sorar). auditor_key.json'u çevrimdışı saklayın.
.\.venv\Scripts\python.exe -m chainlog init --data-dir data --auditor-key D:\guvenli\auditor_key.json
.\.venv\Scripts\python.exe -m chainlog serve --data-dir data

# 2) Agent (log üreten makinede). Uygulama modu: yalnızca bir uygulamanın logları
.\.venv\Scripts\python.exe -m chainlog agent init --config agent.toml --mode app --app-name shop-api `
    --file "C:\shop\logs\*.log" --server https://logs.ornek.local:8443 `
    --server-pubkey <KÖK_İMZA_ANAHTARI> --auditor-pubkey <DENETÇİ_GENEL_ANAHTARI>
#    Sistem modu: --mode system --system-channel System --system-channel Application

# 3) Sunucuda agent'ı kaydet (agent init çıktısındaki komut), dönen token'ı agent'a kaydet, çalıştır
.\.venv\Scripts\python.exe -m chainlog agents --data-dir data add --id ag_xxxx --pubkey <AGENT_ANAHTARI>
.\.venv\Scripts\python.exe -m chainlog agent set-token --config agent.toml
.\.venv\Scripts\python.exe -m chainlog agent run --config agent.toml

# 4) Denetçi (sunucu gerekmez)
.\.venv\Scripts\python.exe -m chainlog verify --data-dir data --pubkey <KÖK_İMZA_ANAHTARI>
.\.venv\Scripts\python.exe -m chainlog search --data-dir data --auditor-key D:\guvenli\auditor_key.json --level WARNING --text "ödeme"
```

## Tek komutla demo

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
.\.venv\Scripts\python.exe scripts\quickstart.py
```

Betik `demo_workspace/` altında gerçek anahtarlarla bir defter kurar, bir uygulama-modu agent kaydedip
örnek logları **kaynağında** şifreler ve paneli kurcalama laboratuvarıyla birlikte http://127.0.0.1:8000
adresinde açar. Giriş bilgileri `demo_workspace/DEMO_CREDENTIALS.txt` dosyasındadır (yalnızca demo içindir;
gerçek kurulumda denetçi anahtarı sunucuyla aynı yerde durmaz). Temizlemek için klasörü silin.

**Denetçi anahtarı tarayıcıda açıldığında** (anahtar sunucuya gönderilmez): agent'ın şifrelediği kayıtlar
yerelde çözülür. Kart numarası, parola ve Bearer token'ı şifrelemeden önce agent üzerinde maskelenmiştir.

![Agent kayıtları tarayıcıda çözülmüş](docs/img/panel-decrypted.png)

**Saldırı:** bir kayıt değiştirilip kayıt, Merkle ve blok özetlerinin tamamı yeniden hesaplanıyor
(`forge_rehash`). İmza anahtarı olmadan imzalar tutmadığı için doğrulayıcı yakalıyor ve mühürleme kilitleniyor:

![Kurcalama tespit edildi](docs/img/panel-tamper-detected.png)

![Bozuk blok](docs/img/panel-tamper-block.png)

Laboratuvarda 8 saldırı var (şifreli metin değiştirme, kayıt silme/kopyalama, zaman damgası kaydırma,
blok silme, kuyruk kesme, bekleyen kayıt silme, tüm özetleri yeniden hesaplama). `--demo` olmadan bu uç
noktalar yoktur.

## Ölçümler

`python bench/benchmark.py` · 20.000 kayıt, blok boyutu 500 · Windows 11, Intel Core i7-13700H,
Python 3.14, NVMe SSD · her kayıt fsync ile diske yazılır. Ham sonuç: [bench/results.json](bench/results.json)

| Ölçüm | Sonuç |
|---|---|
| Agent tarafı: maskele + şifrele + imzala | 5.081 log/sn |
| Sunucu: agent zarfı kabulü (100 zarflık parti, grup commit) | 1.536 log/sn |
| Sunucu: tek tek log, sunucuda şifreleme (eski v2 yolu, her logda fsync) | 162 log/sn |
| Blok mühürleme (500 kayıt) | 117 ms |
| Tam doğrulama (20.500 kayıt, tüm imzalar) | 3,75 sn · 5.463 kayıt/sn |
| Önbellekli (artımlı) doğrulama | 0,029 sn · 130 kat hızlı |
| Boyut: düz metin → şifreli metin → diskte (imza, özet, JSON dahil) | 292 B → 528 B → 1.163 B |
| Saldırı tespiti (demo laboratuvarındaki 8 kurcalama) | **8/8** |

Hangi kontrolün hangi saldırıyı yakaladığı:

| Saldırı | Yakalayan kontroller |
|---|---|
| Şifreli metni değiştir | kayıt özeti, kayıt imzası, Merkle kökü |
| Bloktan kayıt sil | sıra, Merkle kökü |
| Kayıt kopyası ekle | sıra, Merkle kökü |
| Zaman damgasını kaydır | blok özeti, blok imzası, zaman |
| Aradan blok sil | zincir bağı, sıra, checkpoint |
| Son bloğu sil (kuyruk kes) | checkpoint, bekleyen sıra |
| Bekleyen kaydı sil | bekleyen sıra |
| Kaydı değiştirip tüm özetleri yeniden hesapla | kayıt imzası, blok imzası, zincir bağı |

Notlar: Şifreli boyut, uzunluk sızıntısını azaltmak için 256 baytlık sınıflara dolgulanır. Tek tek alımda
darboğaz her logdaki fsync'tir; agent yolu partiyi tek yazma ve tek fsync ile diske indirir, makbuzlar
yine veri diske yazıldıktan sonra döner.

## Komutlar

| Taraf | Komut |
|---|---|
| Sunucu | `init`, `serve [--demo] [--max-skew]`, `pubinfo`, `token issue/list/revoke`, `agents add/list/revoke` |
| Bakım (sunucu kapalı) | `rotate-signing`, `rotate-auditor --new-auditor-key`, `archive --through-block N \| --older-than-days D [--dry-run]` |
| Denetçi | `verify [--checkpoint]`, `verify-archive`, `decrypt --auditor-key … [--auditor-key …]`, `search` |
| Agent | `agent init`, `agent set-token`, `agent run`, `agent once`, `agent status` |

Parolalar istemle sorulur veya `CHAINLOG_PASSPHRASE`, `CHAINLOG_AUDITOR_PASSPHRASE`, `CHAINLOG_NEW_PASSPHRASE`,
`CHAINLOG_AGENT_TOKEN` ortam değişkenlerinden okunur.

## Testler

```powershell
.\.venv\Scripts\python.exe -m pytest
```

62 test: kriptografi ve Merkle, v1 açıklarının regresyonları, API yetkileri, agent uçtan uca (kaynakta
şifreleme, kuyruk dayanıklılığı, kötü niyetli sunucu senaryoları, sahte makbuz), token iptali, anahtar
rotasyonları, arşiv, artımlı doğrulama, saat güvenliği, maskeleme ve arama.

## Güvenlik modeli (özet)

| Tehdit | Sonuç |
|---|---|
| Sunucu diski çalınır / yedek sızar | Loglar okunamaz: çözme anahtarı sunucuda hiç yoktur. |
| Diske yazabilen biri kayıt değiştirir, siler, sıralar, kopyalar | İmza, Merkle, zincir bağı, `seq` ve checkpoint kontrolleri yakalar. |
| Sunucu canlıyken ele geçirilir | Agent loglarını okuyamaz, agent adına log uyduramaz, agent logunu iz bırakmadan silemez. |
| İmza anahtarı sonradan çalınır | Rotasyondan sonraki bloklar eski anahtarla sahtelenemez. |
| Agent susturulur | Kalp atışı boşluğu ve agent sırası defterde görünür. |

Ayrıntılar ve sınırlamalar: [DOCS.md](DOCS.md). Güvenlik açığı bildirimi için lütfen herkese açık issue
yerine GitHub'ın özel güvenlik bildirimi (Security → Report a vulnerability) özelliğini kullanın.

## Bu proje ne değildir

ChainLog dağıtık bir blockchain değildir; tek kurumun loglarını koruyan, imzalı ve hash zinciriyle bağlı,
yalnızca ekleme yapılan bir defterdir. Geri almaya karşı kesin koruma için checkpoint'in harici bir tanığa
gönderilmesi gerekir. Bilinen sınırlamalar [DOCS.md §9](DOCS.md)'da.
