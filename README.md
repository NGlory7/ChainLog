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

## Kurcalama laboratuvarı (demo)

```powershell
.\.venv\Scripts\python.exe -m chainlog init --data-dir demo_data --auditor-key demo_auditor_key.json
.\.venv\Scripts\python.exe -m chainlog serve --data-dir demo_data --demo
```

http://127.0.0.1:8000 adresinde admin token'ıyla giriş yapın. Panelde örnek loglar üretilebilir,
denetçi anahtarı tarayıcıda açılıp kayıtlar yerelde çözülebilir (anahtar sunucuya gönderilmez) ve 8 farklı
saldırı (şifreli metin değiştirme, kayıt silme/kopyalama, blok silme, kuyruk kesme, tüm özetleri yeniden
hesaplama…) uygulanıp doğrulayıcının bunları nasıl yakaladığı görülebilir. `--demo` olmadan bu uç noktalar yoktur.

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

60 test: kriptografi ve Merkle, v1 açıklarının regresyonları, API yetkileri, agent uçtan uca (kaynakta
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
