<div align="center">

```
  ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗
  ╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝
     ██║   ███████║██████╔╝█████╗  ███████║   ██║
     ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║
     ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║
     ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝
  ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
  ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
  ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
  ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
  ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
```

**Otonom IDS/IPS & Ağ Trafik Analiz Aracı**
*Autonomous IDS/IPS & Network Traffic Analysis Tool*

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)
![Version](https://img.shields.io/badge/Version-5.0-orange)
![Scapy](https://img.shields.io/badge/Scapy-2.5+-red)

</div>

---

## 📖 Nedir? / What is it?

**ThreatHunter**, gerçek zamanlı ağ trafiğini izleyen, bilinen saldırı kalıplarını tespit eden ve isteğe bağlı olarak saldırgan IP adreslerini otomatik engelleyen açık kaynaklı bir **IDS/IPS** aracıdır.

> **ThreatHunter** is an open-source **IDS/IPS** tool that monitors network traffic in real-time, detects known attack patterns, and optionally auto-bans attacker IPs.

---

## ✨ Özellikler / Features

### 🔍 Tespit Modülleri / Detection Modules

| # | Modül | Nasıl Çalışır | Module | How It Works |
|---|-------|---------------|--------|--------------|
| 5 | **DoS / SYN Flood** | SYN paket sayısı eşiği aşarsa uyarı | SYN Flood | Alerts when SYN packet count exceeds threshold |
| 6 | **Port Tarama** | Tek IP'den çok fazla farklı porta bağlantı | Port Scan | Detects connections to too many different ports from same IP |
| 7 | **DPI Payload** | Zararlı komut imzaları içeren paketler | DPI Payload | Packets containing malicious command signatures |
| 8 | **ARP / MITM** | ARP tablosunda MAC adresi uyuşmazlığı | ARP / MITM | MAC address mismatch in ARP table |
| 9 | **ICMP Flood** | Ping paket sayısı eşiği aşarsa uyarı | ICMP Flood | Alerts when ping count exceeds threshold |
| 10 | **HTTP Brute Force** | 80/443 portu yoğun HTTP isteği | HTTP Brute Force | Excessive HTTP requests on port 80/443 |
| 11 | **DNS Tüneli** | Çok uzun subdomain sorgularını yakalar | DNS Tunneling | Catches suspiciously long subdomain queries |

### 🛡️ Savunma / Defense

| Özellik | Açıklama |
|---------|----------|
| **IPS — Otomatik Ban** | Windows: `netsh advfirewall` \| Linux: `iptables` |
| **Whitelist** | Güvenilir IP'leri sisteme tanıt, hiç uyarı üretme |
| **Eşik Ayarı** | Her modül için bağımsız hassasiyet ayarı |

### 📊 Dashboard & Raporlama / Dashboard & Reporting

| Özellik | Açıklama |
|---------|----------|
| **Canlı Dashboard** | Paket sayısı, uyarı, uptime, en aktif saldırganlar |
| **Oturum Özeti** | Durdurunca top 5 saldırgan + geo-lookup gösterir |
| **JSON Log** | Her uyarı `alerts.json` dosyasına yazılır |
| **Geo-Lookup** | `requests` kuruluysa saldırgan IP'nin ülkesi gösterilir |

---

## 🚀 Kurulum / Installation

### Gereksinimler / Requirements

- **Python 3.10+**
- **Yönetici / Root** yetkisi
- **Windows:** [Npcap](https://npcap.com/#download) kurulu olmalı *(tool otomatik kontrol eder)*

```bash
# Temel kurulum / Basic install
pip install scapy colorama

# Geo-lookup için / For geo-lookup (opsiyonel/optional)
pip install requests

# Hepsi bir arada / All at once
pip install -r requirements.txt
```

---

## 💻 Kullanım / Usage

```bash
# Windows — PowerShell'i Yönetici olarak aç
python hunter.py

# Linux / macOS
sudo python hunter.py

# İngilizce arayüz
python hunter.py --lang EN
```

---

## 🖥️ Ekran Görüntüleri / Screenshots

### Ana Menü / Main Menu

```
  +-- AYARLAR ---------------------------------------------------
  | [1]   Dil / Language                      [TR]
  | [2]   Ag Karti Sec                        Intel Wi-Fi 6 AX200
  | [3]   Whitelist (Guvenilir IP'ler)        (2 IP)
  | [4]   Esik Degerleri                      DoS:50 Port:15 ICMP:100 HTTP:50
  +-- MODULLER --------------------------------------------------
  | [5]   DoS / SYN Flood Tespiti             [+] AKTIF
  | [6]   Port Tarama (Nmap) Tespiti          [+] AKTIF
  | [7]   DPI -- Zararli Payload Tespiti      [+] AKTIF
  | [8]   ARP Zehirlenmesi (MITM) Tespiti     [+] AKTIF
  | [9]   ICMP Flood (Ping Seli) Tespiti      [-] PASIF
  |[10]   HTTP Brute Force Tespiti            [-] PASIF
  |[11]   DNS Tuneli Tespiti                  [-] PASIF
  +-- IPS -------------------------------------------------------
  |[12]   Otonom Savunma (Otomatik IP Ban)    [-] PASIF
  +--------------------------------------------------------------

  [13]   Tehdit Avini BASLAT >>>
   [0]   Cikis
```

### Canlı Dashboard / Live Dashboard

```
==================================================================
  Sure: 00:02:34    Paket:     12,847    Uyari:    3    Banli:   1
  Arayuz: Intel(R) Wi-Fi 6 AX200 160MHz
  Modul : DoS  PortScan  DPI  ARP
  Zirve : 192.168.1.45(5)  10.0.0.2(2)  172.16.0.1(1)
------------------------------------------------------------------
  [v] CANLI UYARILAR     [*] Durdurmak icin CTRL+C
------------------------------------------------------------------
  [14:22:01]  [!] SYN Flood (DoS)       192.168.1.45   87 SYN/10sn
  [14:22:11]  [!] Port Tarama           192.168.1.45   22 farkli port
  [14:22:11]  [!] IPS --> 192.168.1.45 guvenlik duvarina eklendi!
```

### Oturum Özeti / Session Summary

```
==================================================================
  OTURUM OZETI
------------------------------------------------------------------
  Sure............................  00:12:34
  Toplam Paket....................  45,892
  Toplam Uyari....................  12
  Banlanan IP.....................  3
  Atlatilan (Whitelist)...........  847

  En Aktif Saldirganlari:
    1. 192.168.1.45     8 uyari  (Turkey/Istanbul)
    2. 10.0.0.2         3 uyari  (Germany/Frankfurt)
    3. 172.16.0.1       1 uyari

  Log dosyasi --> alerts.json
==================================================================
```

---

## 📁 Dosya Yapısı / File Structure

```
threat-hunter/
├── hunter.py          # Ana uygulama (tüm kod tek dosyada)
├── requirements.txt   # Python bağımlılıkları
├── alerts.json        # Otomatik oluşturulan uyarı log'u (git'e eklenmez)
├── LICENSE            # MIT Lisansı
├── .gitignore
└── README.md
```

---

## 📜 Log Formatı / Log Format

```json
{"timestamp": "2025-04-15 14:22:01", "src_ip": "192.168.1.45", "type": "SYN Flood (DoS)", "details": "87 SYN/10sn"}
{"timestamp": "2025-04-15 14:22:11", "src_ip": "192.168.1.45", "type": "Port Tarama", "details": "22 farkli port"}
{"timestamp": "2025-04-15 14:22:11", "src_ip": "192.168.1.45", "type": "IPS_BAN", "details": "Firewall rule added"}
```

---

## 🧩 Yeni Modül Ekleme / Adding a New Module

```python
# 1. __init__() içine ekle
self.module_mymodule = False
self.MY_THRESHOLD = 30

# 2. packet_analyzer() içine ekle
if self.module_mymodule and pkt.haslayer(UDP):
    src_ip = pkt[IP].src if pkt.haslayer(IP) else None
    if src_ip:
        self.log_and_print(src_ip, "Ozel Tespit", "detay bilgisi", trigger_ips=False)

# 3. LANG sözlüğüne ekle (TR ve EN)
"opt_mymodule": "Ozel Modulum",

# 4. draw_main_menu() içine ekle
print(C["key"] + "  |[XX] " + C["menu"] + f"  {t('opt_mymodule'):<36}" + badge(hunter.module_mymodule))

# 5. main() döngüsüne ekle
elif choice == "XX": toggle_module(hunter, "module_mymodule", "opt_mymodule")
```

---

## 🔒 IPS — Firewall Entegrasyonu

| Platform | Komut |
|----------|-------|
| Windows | `netsh advfirewall firewall add rule name="TH_BAN_<IP>" dir=in action=block` |
| Linux | `iptables -A INPUT -s <IP> -j DROP` |

> ⚠️ **Uyarı**: IPS modülü kalıcı firewall kuralları ekler. Test ortamında ya da güvendiğiniz ağlarda kullanın.

---

## ⚡ Bilinen Kısıtlamalar / Known Limitations

- TLS/HTTPS trafik DPI modülü tarafından analiz **edilemez** (şifreli)
- Çok yüksek trafik hacminde bazı paketler Scapy tarafından atlanabilir
- IPS modülü yalnızca **gelen (inbound)** trafiği engeller
- DNS Tüneli modülü Scapy'nin `layers.dns` paketini gerektirir

---

## 🤝 Katkıda Bulunma / Contributing

1. Fork'la → `git fork`
2. Branch aç → `git checkout -b feature/yeni-modul`
3. Commit'le → `git commit -m "feat: yeni modül eklendi"`
4. Push et → `git push origin feature/yeni-modul`
5. Pull Request gönder

---

## 📄 Lisans / License

[MIT License](LICENSE) — Özgürce kullanabilir, değiştirebilir ve dağıtabilirsiniz.

---

<div align="center">
<a href="https://github.com/muhammedaliuzunn"><b>Muhammed Ali Uzun</b></a> tarafından ❤️ ile geliştirildi<br>
<i>Developed with ❤️ by <a href="https://github.com/muhammedaliuzunn">Muhammed Ali Uzun</a></i><br><br>
⭐ Beğendiyseniz yıldız vermeyi unutmayın! / Don't forget to star if you like it!
</div>
