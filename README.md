# SecScript-RAG — CPU-Optimized Local Ollama RAG for Secure Coding & Scripting Languages

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Team](https://img.shields.io/badge/Grup-Tak%C4%B1m%2017-brightgreen.svg)](#grup-bilgileri)
[![Ollama](https://img.shields.io/badge/Runtime-Ollama%20%2B%20Open%20WebUI-orange.svg)](#hızlı-başlangıç)
[![CPU Ready](https://img.shields.io/badge/Hardware-CPU%20Optimized%20(3B)-informational.svg)](#model-seçimi-ve-mimari)

**SecScript-RAG**, **CENG472 Secure Coding** ve **CENG367 Scripting Languages** dersleri kapsamında **Takım 17** tarafından geliştirilen, tamamen yerel **CPU** üzerinde yüksek doğrulukla çalışmak üzere optimize edilmiş, **Ollama + Docker Open WebUI** ve **Ubuntu WSL** uyumlu bir **Retrieval-Augmented Generation (RAG)** sistemidir.

---

## Grup Bilgileri

- **Üniversite / Bölüm:** Gazi Üniversitesi Mühendislik Fakültesi — Bilgisayar Mühendisliği Bölümü
- **Ders Sorumlusu:** Dr. Öğr. Üyesi Uraz YAVANOĞLU
- **Grup Numarası:** **Takım 17**
- **Dersler:** CENG472 Secure Coding & CENG367 Scripting Languages
- **Lisans:** [MIT License](LICENSE)

| Ad Soyad | Öğrenci Numarası | Ders | Sorumluluk Alanı |
| --- | --- | --- | --- |
| **Türkay Aydoğan** *(Grup Temsilcisi)* | `23118080010` | CENG472 Secure Coding | RAG Mimarisi, Ollama/Open WebUI Entegrasyonu, Güvenlik Kontrolleri |
| **İsa Emir Yüksel** | `22118080043` | CENG472 Secure Coding | CENG472 Ders Slaytları Kürasyonu, OWASP/CWE Bilgi Tabanı, Değerlendirme |
| **İsmail İbiş** | `24118080006` | CENG367 Scripting Languages | Python/Bash/PowerShell Güvenli Betik Rehberleri & WSL Otomasyonu |

---

## Teslimat Dosyaları

| Dosya / Klasör | Açıklama |
| --- | --- |
| [`rag.zip`](rag.zip) | **Ana Teslimat Arşivi** — İçinde `HOW_TO_IMPLEMENT.md`, temizlenmiş `knowledge_base/`, `Modelfile`, `rag_engine/`, önceden oluşturulmuş `vector_store/`, `setup_wsl.sh`, `docker-compose.yml` ve testler yer alır. |
| [`HOW_TO_IMPLEMENT.md`](HOW_TO_IMPLEMENT.md) | **Detaylı Kurulum, Embedding ve Örnek Çalıştırma Rehberi** (Mevcut Docker Open WebUI + Ollama bağlantısı, Ubuntu WSL kurulumu ve gerçek CPU çalıştırma çıktıları). |
| [`KULLANIM_KILAVUZU.md`](KULLANIM_KILAVUZU.md) | **Pratik Kullanım, Demo ve Sözlü Sunum Kılavuzu** (30 saniyede terminal/web çalıştırma adımları, hazır demo soruları, yeni slayt ekleme ve sık sorulan sorular). |
| [`Modelfile`](Modelfile) | `qwen2.5:3b` tabanlı, 8K bağlamlı, düşük sıcaklık (`0.15`) ve Prompt Injection korumalı `secscript-rag` Ollama model tanımı. |
| [`knowledge_base/`](knowledge_base/) | CENG472 ders slaytlarının tamamı (244 slayt) + OWASP Top 10/CWE Top 25 + Python/Bash/PowerShell güvenli betik rehberlerinden oluşan 8 yapılandırılmış Markdown dokümanı. |
| [`rag_engine/`](rag_engine/) | CENG472 Slayt 62–63 ilkelerine göre aşamaları ayrıştırılmış, **Hibrit Dense + BM25 (RRF)** aramalı, Prompt Injection & SSRF & Path Traversal korumalı Python RAG motoru. |
| [`setup_wsl.sh`](setup_wsl.sh) / [`setup_windows.ps1`](setup_windows.ps1) | Ubuntu WSL ve Windows PowerShell için tek komutla model indirme ve Ollama embedding betikleri. |
| [`LICENSE`](LICENSE) | MIT Lisansı. |

---

## Model Seçimi ve Mimari

Proje gereksinimleri doğrultusunda **27B gibi ağır modeller** ve **yalnızca kod tamamlamaya odaklanan Codex modelleri** bilinçli olarak tercih edilmemiştir. Bunun yerine saf **CPU** üzerinde akıcı çalışan küçük bir LLM ile **iyi küratörlüğü yapılmış bilgi tabanı + hibrit geri getirme (Dense + BM25 RRF)** birleştirilmiştir:

```mermaid
flowchart LR
    KB["knowledge_base/*.md\n(8 Belge / 244 Slayt + Scripting)"] --> CHK["Semantic Chunker\n(Başlık & Slayt İzlenebilirliği)"]
    CHK --> EMB["Ollama /api/embed\n(bge-m3 / nomic-embed-text)"]
    EMB --> IDX["Portable Hybrid Store\n(Cosine + BM25 + RRF)"]
    Q["Kullanıcı Sorusu\n(TR veya EN)"] --> SEC["Güvenlik Katmanı\n(Uzunluk + NFC + Injection Kontrolü)"]
    SEC --> RET["Hibrit Arama (Top-5)\n+ Kapsam Dışı Guardrail"]
    IDX --> RET
    RET --> GEN["Ollama CPU LLM\nsecscript-rag (qwen2.5:3b, 1.9 GB)"]
    GEN --> ANS["Kaynak Atıflı Güvenli Yanıt"]
```

- **Üretici Model (LLM):** `qwen2.5:3b` (`~1.9 GB`, özel `Modelfile` ile `secscript-rag`) — düşük RAM, yüksek bağlam sadakati, Türkçe ve İngilizce teknik destek.
- **Gömme Modeli (Embedding):** `bge-m3` (`~1.2 GB`, 100+ dil, Türkçe sorgu → İngilizce CENG472 slaytı eşleştirme) veya ultra-hafif alternatif `nomic-embed-text` (`~274 MB`).

---

## Hızlı Başlangıç

### 1. Mevcut Ollama + Docker Open WebUI Üzerinde (3 Komut + UI Yükleme)

```bash
ollama pull qwen2.5:3b
ollama pull bge-m3
ollama create secscript-rag -f Modelfile
```

Ardından Open WebUI'de **Admin Panel → Settings → Documents** altında Embedding Engine olarak `Ollama` ve model olarak `bge-m3` seçin; **Workspace → Knowledge** bölümüne `knowledge_base/` içindeki 8 `.md` dosyasını yükleyip `secscript-rag` modeline bağlayın. Tüm ayrıntılar için [`HOW_TO_IMPLEMENT.md`](HOW_TO_IMPLEMENT.md) dosyasına bakın.

### 2. Ubuntu WSL Üzerinde Otomatik Embedding ve CLI Çalıştırma

```bash
unzip rag.zip -d secscript-rag && cd secscript-rag
chmod +x setup_wsl.sh
./setup_wsl.sh
source .venv/bin/activate
python3 -m rag_engine.query -q "STRIDE tehdit modellemesi nedir?" --cpu-only
```

---

## Doğrulanmış Kıyaslama Özeti (CPU Modu)

Tüm kıyaslamalar **Ollama v0.40.21** üzerinde `--cpu-only` (`num_gpu=0`) ile saf CPU modunda (Intel Core i5-12450H) gerçek olarak çalıştırılmıştır:

| Metrik | Sonuç (Saf CPU) |
| --- | --- |
| **İndekslenen Bilgi Tabanı** | `8 belge` · `244 ders slaytı + OWASP/Scripting` → **`239 semantik parça`** |
| **Hit@1 (15 TR/EN Soru)** | **`%100.0` (15/15)** |
| **Recall@5 (15 TR/EN Soru)** | **`%100.0` (15/15)** |
| **MRR (Mean Reciprocal Rank)** | **`1.0000`** |
| **Ortalama CPU Erişim Süresi** | **`92.4 ms`** (`bge-m3` + BM25 RRF) |
| **Saf CPU Üretim Hızı (`secscript-rag` / `qwen2.5:3b`)** | **`11.1 – 13.7 token/sn`** |
| **Kapsam Dışı Reddetme & Prompt Injection Savunması** | **`PASS` (`0` LLM token harcamasıyla bloklama)** |
| **Güvenlik & RAG Birim Testleri** | **`7 / 7 PASS`** |

Ayrıntılı kurulum adımları, Open WebUI ekran ayarları ve doğrulanmış tam terminal çıktıları için [`HOW_TO_IMPLEMENT.md`](HOW_TO_IMPLEMENT.md) dosyasına bakınız.

---

## Lisans

Bu proje **MIT Lisansı** ile lisanslanmıştır. Ayrıntılar için [`LICENSE`](LICENSE) dosyasına bakabilirsiniz.
