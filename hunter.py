"""
╔══════════════════════════════════════════════════════════════════╗
║          T H R E A T   H U N T E R   v5.0                        ║
║  Otonom IDS/IPS & Ağ Trafik Analiz Aracı                         ║
║  Autonomous IDS/IPS & Network Traffic Analysis Tool              ║
║                                                                  ║
║  Geliştirici / Author : Muhammed Ali Uzun                        ║
║  Telif Hakki / Copyright (c) 2026 Muhammed Ali Uzun              ║ 
║  Lisans  / License    : MIT                                      ║
║  Platform             : Windows  /  Linux                        ║
╚══════════════════════════════════════════════════════════════════╝

Kurulum / Install:
    pip install scapy colorama requests

Kullanım / Usage:
    python hunter.py              # Türkçe arayüz (varsayılan)
    python hunter.py --lang EN    # English interface

Modüller:
    DoS/SYN Flood, Port Tarama, DPI, ARP/MITM,
    ICMP Flood, HTTP Brute Force, DNS Tüneli, IPS (Auto-ban)

Yeni modül eklemek için:
    1. __init__() → self.module_X = False
    2. packet_analyzer() → yeni if bloğu
    3. LANG → yeni anahtar
    4. draw_main_menu() → yeni satır
    5. main() → yeni elif
"""

# ══════════════════════════════════════════════════════════════════
#  IMPORTS
# ══════════════════════════════════════════════════════════════════
import os
import sys
import time
import threading
import json
import ctypes
import subprocess
import argparse
from collections import defaultdict, deque
from datetime import datetime

from colorama import Fore, Style, init

# ── Scapy ─────────────────────────────────────────────────────────
try:
    from scapy.all import sniff, TCP, IP, Raw, ARP, ICMP, UDP, get_if_list
    try:
        from scapy.layers.dns import DNS, DNSQR
        _HAS_DNS = True
    except ImportError:
        _HAS_DNS = False
except ImportError:
    print("[-] Scapy kurulu değil  →  pip install scapy colorama")
    sys.exit(1)

try:
    from scapy.arch.windows import get_windows_if_list as _win_iface_list
    _HAS_WIN_IFACE = True
except ImportError:
    _HAS_WIN_IFACE = False

# ── İsteğe bağlı: coğrafi IP sorgusu ─────────────────────────────
try:
    import requests as _requests
    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

import signal

init(autoreset=True)

# ══════════════════════════════════════════════════════════════════
#  RENK PALETİ
# ══════════════════════════════════════════════════════════════════
R = Style.RESET_ALL
C = {
    "banner":  Fore.CYAN    + Style.BRIGHT,
    "title":   Fore.GREEN   + Style.BRIGHT,
    "sub":     Fore.YELLOW,
    "sep":     Fore.BLUE    + Style.BRIGHT,
    "menu":    Fore.WHITE,
    "key":     Fore.CYAN    + Style.BRIGHT,
    "on":      Fore.GREEN   + Style.BRIGHT,
    "off":     Fore.RED     + Style.BRIGHT,
    "iface":   Fore.MAGENTA + Style.BRIGHT,
    "info":    Fore.CYAN,
    "ok":      Fore.GREEN   + Style.BRIGHT,
    "warn":    Fore.YELLOW  + Style.BRIGHT,
    "err":     Fore.RED     + Style.BRIGHT,
    "alert":   Fore.RED     + Style.BRIGHT,
    "ban":     Fore.MAGENTA + Style.BRIGHT,
    "dim":     Style.DIM,
    "stat":    Fore.CYAN,
    "back":    Fore.YELLOW  + Style.BRIGHT,
    "go":      Fore.GREEN   + Style.BRIGHT,
    "num":     Fore.WHITE   + Style.BRIGHT,
    "hot":     Fore.RED     + Style.BRIGHT,
    "wl":      Fore.GREEN,
}

# ══════════════════════════════════════════════════════════════════
#  ÇOKLU DİL SÖZLÜĞÜ  (TR / EN)
# ══════════════════════════════════════════════════════════════════
LANG: dict[str, dict[str, str]] = {
    "TR": {
        # Genel
        "admin_err":      "[-] HATA: Yönetici (Admin/Root) yetkisi gerekli!",
        "admin_hint_w":   "  → Windows: Sağ tık → Yönetici olarak çalıştır",
        "admin_hint_l":   "  → Linux  : sudo python hunter.py",
        "menu_title":     "Otonom IDS/IPS & Trafik Analiz Servisi  |  v5.0",
        "dev_by":         "Geliştirici: Muhammed Ali Uzun  |  Açık Kaynak Ağ Güvenliği",
        "any_key":        "  [Enter] Devam et",
        "back":           "Geri  (Ana Menü)",
        "closing":        "[*] Servis kapatılıyor...",
        # Ana menü
        "opt_lang":       "Dil / Language",
        "opt_iface":      "Ağ Kartı Seç",
        "opt_whitelist":  "Whitelist (Güvenilir IP'ler)",
        "opt_threshold":  "Eşik Değerleri",
        "opt_dos":        "DoS / SYN Flood Tespiti",
        "opt_port":       "Port Tarama (Nmap) Tespiti",
        "opt_dpi":        "DPI — Zararlı Payload Tespiti",
        "opt_arp":        "ARP Zehirlenmesi (MITM) Tespiti",
        "opt_icmp":       "ICMP Flood (Ping Seli) Tespiti",
        "opt_http":       "HTTP Brute Force Tespiti",
        "opt_dns":        "DNS Tüneli Tespiti",
        "opt_ips":        "Otonom Savunma (Otomatik IP Banlama)",
        "opt_start":      "Tehdit Avını  B A S L A T  >>>",
        "opt_exit":       "Cikis",
        # Durum
        "state_on":       "AKTIF",
        "state_off":      "PASIF",
        "no_iface":       "--- secilmedi ---",
        "select_prompt":  "  >> Secim: ",
        # Ağ kartı menüsü
        "iface_title":    "Ag Karti Secimi",
        "iface_hint":     "Numara girin  |  [0] Geri",
        "iface_prompt":   "  >> Kart No: ",
        "iface_ok":       "[+] Secildi --> {}",
        "iface_err":      "[-] Gecersiz numara, tekrar deneyin.",
        "iface_none":     "[-] Hicbir ag karti bulunamadi!",
        # Whitelist menüsü
        "wl_title":       "Whitelist Yonetimi",
        "wl_hint":        "[A] IP Ekle  [R] IP Sil  [0] Geri",
        "wl_empty":       "  (Whitelist bos)",
        "wl_add":         "  >> Eklenecek IP: ",
        "wl_del":         "  >> Silinecek IP numarasi: ",
        "wl_added":       "[+] {} whitelist'e eklendi.",
        "wl_removed":     "[-] {} whitelist'ten silindi.",
        "wl_invalid_ip":  "[-] Gecersiz IP adresi.",
        "wl_not_found":   "[-] IP bulunamadi.",
        # Threshold menüsü
        "thr_title":      "Esik Degerleri Ayari",
        "thr_hint":       "Numara secin, sonra yeni degeri girin  |  [0] Geri",
        "thr_dos":        "DoS SYN esigi (paket/10sn)",
        "thr_port":       "PortScan esigi (farkli port/10sn)",
        "thr_icmp":       "ICMP Flood esigi (ping/10sn)",
        "thr_http":       "HTTP Brute Force esigi (istek/10sn)",
        "thr_prompt":     "  >> Yeni deger: ",
        "thr_ok":         "[+] Guncellendi: {} = {}",
        "thr_err":        "[-] Gecersiz deger (pozitif tam sayi olmali).",
        # Toggle
        "toggle_on":      "[+] {} --> AKTIFLESTIRILDI",
        "toggle_off":     "[-] {} --> DEVRE DISI",
        # Baslat
        "err_iface":      "[-] Once bir ag karti secin!  (Menu --> 2)",
        "err_module":     "[-] En az bir analiz modulu acik olmali!",
        "err_npcap":      "[-] HATA: Npcap kurulu degil! Scapy Windows'ta Npcap gerektirir.",
        "err_npcap_url":  "     --> https://npcap.com/#download adresinden indirin.",
        "starting":       "[*] Dinleniyor --> {}",
        "stop_msg":       "[*] Durdurmak icin CTRL+C",
        "sniff_err_dev":  "[-] Ag karti bulunamadi. Kart secimini kontrol edin.",
        "sniff_err_perm": "[-] Izin hatasi. Yonetici olarak calistirin.",
        "sniff_err_gen":  "[-] Beklenmeyen hata: {}",
        # Dashboard
        "dash_uptime":    "Sure",
        "dash_pkts":      "Paket",
        "dash_alerts":    "Uyari",
        "dash_banned":    "Banli",
        "dash_iface":     "Arayuz",
        "dash_modules":   "Moduller",
        "dash_top":       "Top Saldirganlari",
        "dash_log":       "CANLI UYARILAR",
        "dash_no_top":    "Henuz tespit yok",
        # Uyarı türleri
        "alert_dos":      "SYN Flood (DoS)",
        "alert_port":     "Port Tarama",
        "alert_dpi":      "Zararli Payload",
        "alert_arp":      "ARP Sahteciligi (MITM)",
        "alert_icmp":     "ICMP Flood (Ping Seli)",
        "alert_http":     "HTTP Brute Force",
        "alert_dns":      "DNS Tuneli",
        "banned_msg":     "[!] IPS --> {} guvenlik duvarina eklendi!",
        # Oturum özeti
        "sum_title":      "OTURUM OZETI",
        "sum_duration":   "Sure",
        "sum_packets":    "Toplam Paket",
        "sum_alerts":     "Toplam Uyari",
        "sum_banned":     "Banlanan IP",
        "sum_wl":         "Atlatilan (Whitelist)",
        "sum_top":        "En Aktif Saldirganlari",
        "sum_no_attack":  "  Hicbir tehdit tespit edilmedi.",
        "sum_log":        "Log dosyasi --> {}",
    },
    "EN": {
        "admin_err":      "[-] ERROR: Administrator (Root) privileges required!",
        "admin_hint_w":   "  -> Windows: Right-click -> Run as Administrator",
        "admin_hint_l":   "  -> Linux  : sudo python hunter.py",
        "menu_title":     "Autonomous IDS/IPS & Traffic Analysis Service  |  v5.0",
        "dev_by":         "Developed by: Muhammed Ali Uzun  |  Open Source Network Security",
        "any_key":        "  [Enter] Continue",
        "back":           "Back  (Main Menu)",
        "closing":        "[*] Service shutting down...",
        "opt_lang":       "Dil / Language",
        "opt_iface":      "Select Network Interface",
        "opt_whitelist":  "Whitelist (Trusted IPs)",
        "opt_threshold":  "Detection Thresholds",
        "opt_dos":        "DoS / SYN Flood Detection",
        "opt_port":       "Port Scan (Nmap) Detection",
        "opt_dpi":        "DPI — Malicious Payload Detection",
        "opt_arp":        "ARP Spoofing (MITM) Detection",
        "opt_icmp":       "ICMP Flood (Ping Flood) Detection",
        "opt_http":       "HTTP Brute Force Detection",
        "opt_dns":        "DNS Tunneling Detection",
        "opt_ips":        "Autonomous Defense (Auto IP Ban)",
        "opt_start":      "S T A R T   Threat Hunt  >>>",
        "opt_exit":       "Exit",
        "state_on":       "ACTIVE",
        "state_off":      " IDLE ",
        "no_iface":       "--- not selected ---",
        "select_prompt":  "  >> Choice: ",
        "iface_title":    "Network Interface Selection",
        "iface_hint":     "Enter number  |  [0] Back",
        "iface_prompt":   "  >> Interface No: ",
        "iface_ok":       "[+] Selected --> {}",
        "iface_err":      "[-] Invalid number, try again.",
        "iface_none":     "[-] No network interfaces found!",
        "wl_title":       "Whitelist Management",
        "wl_hint":        "[A] Add IP  [R] Remove IP  [0] Back",
        "wl_empty":       "  (Whitelist is empty)",
        "wl_add":         "  >> IP to add: ",
        "wl_del":         "  >> IP number to remove: ",
        "wl_added":       "[+] {} added to whitelist.",
        "wl_removed":     "[-] {} removed from whitelist.",
        "wl_invalid_ip":  "[-] Invalid IP address.",
        "wl_not_found":   "[-] IP not found.",
        "thr_title":      "Detection Threshold Settings",
        "thr_hint":       "Select number then enter new value  |  [0] Back",
        "thr_dos":        "DoS SYN threshold (packets/10s)",
        "thr_port":       "PortScan threshold (unique ports/10s)",
        "thr_icmp":       "ICMP Flood threshold (pings/10s)",
        "thr_http":       "HTTP Brute Force threshold (requests/10s)",
        "thr_prompt":     "  >> New value: ",
        "thr_ok":         "[+] Updated: {} = {}",
        "thr_err":        "[-] Invalid value (must be a positive integer).",
        "toggle_on":      "[+] {} --> ACTIVATED",
        "toggle_off":     "[-] {} --> DEACTIVATED",
        "err_iface":      "[-] Select a network interface first!  (Menu --> 2)",
        "err_module":     "[-] At least one analysis module must be active!",
        "err_npcap":      "[-] ERROR: Npcap is not installed! Scapy requires Npcap on Windows.",
        "err_npcap_url":  "     --> Download from: https://npcap.com/#download",
        "starting":       "[*] Listening on --> {}",
        "stop_msg":       "[*] Press CTRL+C to stop.",
        "sniff_err_dev":  "[-] Interface not found. Check your interface selection.",
        "sniff_err_perm": "[-] Permission error. Run as Administrator.",
        "sniff_err_gen":  "[-] Unexpected error: {}",
        "dash_uptime":    "Uptime",
        "dash_pkts":      "Packets",
        "dash_alerts":    "Alerts",
        "dash_banned":    "Banned",
        "dash_iface":     "Interface",
        "dash_modules":   "Modules",
        "dash_top":       "Top Attackers",
        "dash_log":       "LIVE ALERTS",
        "dash_no_top":    "No threats detected yet",
        "alert_dos":      "SYN Flood (DoS)",
        "alert_port":     "Port Scan",
        "alert_dpi":      "Malicious Payload",
        "alert_arp":      "ARP Spoofing (MITM)",
        "alert_icmp":     "ICMP Flood",
        "alert_http":     "HTTP Brute Force",
        "alert_dns":      "DNS Tunneling",
        "banned_msg":     "[!] IPS --> {} added to Firewall!",
        "sum_title":      "SESSION SUMMARY",
        "sum_duration":   "Duration",
        "sum_packets":    "Total Packets",
        "sum_alerts":     "Total Alerts",
        "sum_banned":     "Banned IPs",
        "sum_wl":         "Skipped (Whitelist)",
        "sum_top":        "Most Active Attackers",
        "sum_no_attack":  "  No threats detected.",
        "sum_log":        "Log file --> {}",
    },
}

# ══════════════════════════════════════════════════════════════════
#  BANNER
# ══════════════════════════════════════════════════════════════════
BANNER = r"""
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
"""

# ══════════════════════════════════════════════════════════════════
#  YARDIMCI FONKSİYONLAR
# ══════════════════════════════════════════════════════════════════

def is_admin() -> bool:
    try:
        return os.getuid() == 0
    except AttributeError:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def pause(t):
    input(C["warn"] + t("any_key") + R)


def hline(char: str = "=", width: int = 66, color: str | None = None):
    # ASCII karakterler kullan — Unicode box chars bazı terminallerde kırılıyor
    print((color or C["sep"]) + char * width + R)


def section_header(title: str, width: int = 66):
    pad = width - len(title) - 4
    pad = max(pad, 0)
    print(C["sep"] + "+-" + C["title"] + " " + title + " " + C["sep"] + "-" * pad + "+" + R)


def fmt_duration(seconds: float) -> str:
    s = int(seconds)
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{sec:02d}" if h else f"{m:02d}:{sec:02d}"


def is_valid_ip(ip: str) -> bool:
    parts = ip.strip().split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def get_interfaces() -> list[tuple[str, str]]:
    """[(scapy_adi, okunabilir_ad), ...]"""
    if _HAS_WIN_IFACE:
        try:
            ifaces = _win_iface_list()
            result = [
                (ifc.get("name", ""), ifc.get("description", ifc.get("name", "")))
                for ifc in ifaces if ifc.get("name")
            ]
            if result:
                return result
        except Exception:
            pass
    return [(i, i) for i in get_if_list()]


def check_npcap() -> bool:
    """Windows'ta Npcap veya WinPcap servisinin çalışıp çalışmadığını kontrol eder."""
    if os.name != "nt":
        return True
    for svc in ("npcap", "npf"):
        try:
            r = subprocess.run(
                ["sc", "query", svc],
                capture_output=True, text=True, timeout=3
            )
            if "RUNNING" in r.stdout:
                return True
        except Exception:
            pass
    return False


def geo_lookup(ip: str) -> str:
    """
    IP'nin coğrafi konumunu döndürür.
    Sadece 'requests' kuruluysa çalışır, aksi halde boş string.
    Arka planda, sniffing'i bloke etmez.
    """
    if not _HAS_REQUESTS:
        return ""
    try:
        r = _requests.get(
            f"http://ip-api.com/json/{ip}?fields=country,city",
            timeout=2
        )
        if r.status_code == 200:
            d = r.json()
            return f"{d.get('country','?')}/{d.get('city','?')}"
    except Exception:
        pass
    return ""


# ══════════════════════════════════════════════════════════════════
#  THREAT HUNTER SERVİSİ
# ══════════════════════════════════════════════════════════════════

class ThreatHunterService:
    """
    IDS/IPS analiz motoru — v5.0

    Genişletme örneği:
        class MyModule(ThreatHunterService):
            def packet_analyzer(self, pkt):
                super().packet_analyzer(pkt)
                # Özel analiz kodu
    """

    def __init__(self):
        self.lang          : str        = "TR"
        self.interface     : str | None = None   # Scapy teknik adı
        self.iface_display : str | None = None   # Okunabilir ad
        self.log_file      : str        = "alerts.json"

        # Çalışma durumu
        self.running     = False
        self.start_time  = 0.0

        # İstatistikler
        self.stat_packets       = 0
        self.stat_alerts        = 0
        self.stat_wl_skipped    = 0   # Whitelist tarafından atlanan paket sayısı

        # Alert tamponu (son 200 giriş)
        self._alert_buf: deque = deque(maxlen=200)

        # Thread kilitleri
        self._lock       = threading.Lock()  # veriler için
        self._print_lock = threading.Lock()  # terminal yazımı için

        # ── Takip yapıları ─────────────────────────────────────────
        self.syn_counter        : defaultdict = defaultdict(int)
        self.port_scan_tracker  : defaultdict = defaultdict(set)
        self.icmp_counter       : defaultdict = defaultdict(int)
        self.http_counter       : defaultdict = defaultdict(int)
        self.dns_tracker        : defaultdict = defaultdict(set)
        self.mac_ip_mapping     : dict        = {}
        self.last_alert_time    : defaultdict = defaultdict(float)
        self.banned_ips         : set         = set()
        self.ip_alert_count     : defaultdict = defaultdict(int)  # top saldırgan

        # ── Whitelist ──────────────────────────────────────────────
        self.whitelist: set = set()

        # ── Modüller ───────────────────────────────────────────────
        self.module_dos      = True
        self.module_portscan = True
        self.module_dpi      = True
        self.module_arp      = True
        self.module_icmp     = False
        self.module_http     = False
        self.module_dns      = False
        self.module_ips      = False

        # ── Eşik değerleri (ayarlanabilir) ────────────────────────
        self.DOS_THRESHOLD      = 50
        self.PORTSCAN_THRESHOLD = 15
        self.ICMP_THRESHOLD     = 100
        self.HTTP_THRESHOLD     = 50

        # ── DPI imzaları ───────────────────────────────────────────
        self.DANGEROUS_PAYLOADS: list[bytes] = [
            b"eval(",
            b"cmd.exe",
            b"/bin/bash",
            b"wget http",
            b"curl http",
            b"nc -e",
            b"ncat -e",
            b"python -c",
            b"base64 -d",
            b"powershell",
            b"meterpreter",
            b"/etc/passwd",
        ]

    # ── Çeviri ────────────────────────────────────────────────────
    def t(self, key: str) -> str:
        return LANG[self.lang].get(key, key)

    # ══════════════════════════════════════════════════════════════
    #  IPS — Otomatik IP Engelleme
    # ══════════════════════════════════════════════════════════════

    def block_ip(self, ip: str):
        if ip in self.banned_ips or not self.module_ips or ip in self.whitelist:
            return
        try:
            if os.name == "nt":
                subprocess.run(
                    f'netsh advfirewall firewall add rule '
                    f'name="TH_BAN_{ip}" dir=in action=block remoteip={ip}',
                    shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            else:
                subprocess.run(
                    f"iptables -A INPUT -s {ip} -j DROP",
                    shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            self.banned_ips.add(ip)
            self._record_alert(
                display=C["ban"] + self.t("banned_msg").format(ip) + R,
                raw_type="IPS_BAN", src_ip=ip, detail="Firewall rule added",
            )
        except Exception:
            pass

    # ══════════════════════════════════════════════════════════════
    #  Loglama & Alert Kaydı
    # ══════════════════════════════════════════════════════════════

    def _record_alert(self, display: str, *, raw_type: str,
                      src_ip: str = "-", detail: str = ""):
        """Thread-safe alert kaydı → tampon + JSON log."""
        ts = datetime.now().strftime("%H:%M:%S")
        entry = f"  [{ts}]  {display}"
        with self._lock:
            self._alert_buf.append(entry)
            self.stat_alerts += 1
            if src_ip != "-":
                self.ip_alert_count[src_ip] += 1

        log = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip":    src_ip,
            "type":      raw_type,
            "details":   detail,
        }
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(log, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def log_and_print(self, src_ip: str, attack_type: str,
                      detail: str, trigger_ips: bool = False):
        """Tekrar sınırlı uyarı (aynı IP+tür için 10 sn bekleme)."""
        # Whitelist kontrolü
        if src_ip in self.whitelist:
            with self._lock:
                self.stat_wl_skipped += 1
            return

        now = time.time()
        key = f"{src_ip}_{attack_type}"
        if now - self.last_alert_time[key] < 10:
            return
        self.last_alert_time[key] = now

        display = (
            C["alert"] + f"[!] {attack_type:<24}" + R +
            C["warn"]  + f"  {src_ip:<18}" + R +
            C["dim"]   + f"  {detail}" + R
        )
        self._record_alert(display, raw_type=attack_type, src_ip=src_ip, detail=detail)

        if trigger_ips:
            self.block_ip(src_ip)

    # ══════════════════════════════════════════════════════════════
    #  Paket Analiz Motoru
    # ══════════════════════════════════════════════════════════════

    def packet_analyzer(self, pkt):
        if not self.running:
            return

        with self._lock:
            self.stat_packets += 1

        # ── ARP Zehirlenmesi / MITM ───────────────────────────────
        if self.module_arp and pkt.haslayer(ARP) and pkt[ARP].op == 2:
            mac, ip_a = pkt[ARP].hwsrc, pkt[ARP].psrc
            if ip_a in self.whitelist:
                return
            if ip_a in self.mac_ip_mapping:
                if self.mac_ip_mapping[ip_a] != mac:
                    self.log_and_print(
                        ip_a, self.t("alert_arp"),
                        f"MAC: {self.mac_ip_mapping[ip_a]} --> {mac}",
                    )
            else:
                self.mac_ip_mapping[ip_a] = mac

        # ── ICMP Flood ────────────────────────────────────────────
        if self.module_icmp and pkt.haslayer(ICMP) and pkt.haslayer(IP):
            if pkt[ICMP].type == 8:   # Echo Request
                src = pkt[IP].src
                if src not in self.whitelist:
                    self.icmp_counter[src] += 1
                    if self.icmp_counter[src] > self.ICMP_THRESHOLD:
                        self.log_and_print(
                            src, self.t("alert_icmp"),
                            f"{self.icmp_counter[src]} ping/10sn",
                            trigger_ips=True,
                        )

        # ── DNS Tüneli ────────────────────────────────────────────
        if self.module_dns and _HAS_DNS and pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            if pkt.haslayer(IP):
                src = pkt[IP].src
                if src not in self.whitelist:
                    try:
                        qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                        parts = qname.split(".")
                        # Uzun subdomain veya çok fazla label → tünel şüphesi
                        subdomain_len = len(".".join(parts[:-2])) if len(parts) > 2 else 0
                        max_label     = max((len(p) for p in parts), default=0)
                        if subdomain_len > 50 or max_label > 30:
                            self.log_and_print(
                                src, self.t("alert_dns"),
                                f"Kucuk: {qname[:55]}..."[:60],
                            )
                    except Exception:
                        pass

        # ── IP + TCP gerektiren kontroller ────────────────────────
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return

        src_ip   = pkt[IP].src
        dst_port = pkt[TCP].dport
        flags    = pkt[TCP].flags

        if src_ip in self.whitelist:
            return

        # ── DoS / SYN Flood ───────────────────────────────────────
        if self.module_dos and flags == "S":
            self.syn_counter[src_ip] += 1
            if self.syn_counter[src_ip] > self.DOS_THRESHOLD:
                self.log_and_print(
                    src_ip, self.t("alert_dos"),
                    f"{self.syn_counter[src_ip]} SYN/10sn",
                    trigger_ips=True,
                )

        # ── Port Tarama ───────────────────────────────────────────
        if self.module_portscan and flags == "S":
            self.port_scan_tracker[src_ip].add(dst_port)
            if len(self.port_scan_tracker[src_ip]) > self.PORTSCAN_THRESHOLD:
                self.log_and_print(
                    src_ip, self.t("alert_port"),
                    f"{len(self.port_scan_tracker[src_ip])} farkli port",
                    trigger_ips=True,
                )

        # ── DPI / Zararlı Payload ─────────────────────────────────
        if self.module_dpi and pkt.haslayer(Raw):
            payload = pkt[Raw].load
            for sig in self.DANGEROUS_PAYLOADS:
                if sig in payload:
                    self.log_and_print(
                        src_ip, self.t("alert_dpi"),
                        f"Imza: {sig.decode(errors='ignore')}",
                        trigger_ips=True,
                    )
                    break

        # ── HTTP Brute Force ──────────────────────────────────────
        if self.module_http and pkt.haslayer(Raw) and dst_port in (80, 443, 8080, 8443):
            try:
                payload = pkt[Raw].load
                if payload[:4] in (b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE"):
                    self.http_counter[src_ip] += 1
                    if self.http_counter[src_ip] > self.HTTP_THRESHOLD:
                        self.log_and_print(
                            src_ip, self.t("alert_http"),
                            f"{self.http_counter[src_ip]} HTTP istek/10sn port:{dst_port}",
                            trigger_ips=True,
                        )
            except Exception:
                pass

    # ── Periyodik sayaç sıfırlama ─────────────────────────────────
    def _reset_counters_worker(self):
        while self.running:
            time.sleep(10)
            with self._lock:
                self.syn_counter.clear()
                self.port_scan_tracker.clear()
                self.icmp_counter.clear()
                self.http_counter.clear()
                self.dns_tracker.clear()

    # ══════════════════════════════════════════════════════════════
    #  CANLI DASHBOARD
    # ══════════════════════════════════════════════════════════════

    def _build_stats_bar(self) -> list[str]:
        """9 satırlık istatistik barını döndürür."""
        elapsed = time.time() - self.start_time
        with self._lock:
            pkts    = self.stat_packets
            alerts  = self.stat_alerts
            banned  = len(self.banned_ips)
            wl_skip = self.stat_wl_skipped
            top3    = sorted(self.ip_alert_count.items(),
                             key=lambda x: x[1], reverse=True)[:3]

        mods = []
        if self.module_dos:      mods.append(C["on"]  + "DoS"      + R)
        if self.module_portscan: mods.append(C["on"]  + "PortScan" + R)
        if self.module_dpi:      mods.append(C["on"]  + "DPI"      + R)
        if self.module_arp:      mods.append(C["on"]  + "ARP"      + R)
        if self.module_icmp:     mods.append(C["on"]  + "ICMP"     + R)
        if self.module_http:     mods.append(C["on"]  + "HTTP"     + R)
        if self.module_dns:      mods.append(C["on"]  + "DNS"      + R)
        if self.module_ips:      mods.append(C["ban"] + "IPS!"     + R)
        mods_str = "  ".join(mods) if mods else C["off"] + "(none)" + R

        iface = self.iface_display or self.interface or "-"

        if top3:
            top_str = "  ".join(
                C["hot"] + f"{ip}" + R + C["dim"] + f"({cnt})" + R
                for ip, cnt in top3
            )
        else:
            top_str = C["dim"] + self.t("dash_no_top") + R

        wl_info = (C["wl"] + f"  WL:{wl_skip}" + R) if self.whitelist else ""

        return [
            C["sep"] + "=" * 66 + R,
            (
                C["key"]  + f"  Sure: "    + C["stat"]  + f"{fmt_duration(elapsed):<12}" + R +
                C["key"]  + f"  Paket: "   + C["stat"]  + f"{pkts:>10,}" + R +
                C["key"]  + f"  Uyari: "   + C["alert"] + f"{alerts:>6}" + R +
                C["key"]  + f"  Banli: "   + C["ban"]   + f"{banned:>4}" + R +
                wl_info
            ),
            C["key"] + f"  Arayuz: "  + C["iface"] + iface + R,
            C["key"] + f"  Modul : "  + mods_str,
            C["key"] + f"  Zirve : "  + top_str,
            C["sep"] + "-" * 66 + R,
            C["title"] + f"  [v] {self.t('dash_log')}  " +
            C["dim"] + f"  {self.t('stop_msg')}" + R,
            C["sep"] + "-" * 66 + R,
        ]

    _STATS_BAR_HEIGHT = 8   # _build_stats_bar() satır sayısı

    def _dashboard_worker(self):
        """
        Arka plan thread:
        1. İstatistik barını ANSI ile in-place günceller
        2. Yeni alert satırlarını barın altına ekler
        """
        last_alert_idx = 0

        # İlk kez bas
        with self._print_lock:
            for line in self._build_stats_bar():
                sys.stdout.write(line + "\n")
            sys.stdout.flush()

        while self.running:
            time.sleep(0.8)
            with self._print_lock:
                with self._lock:
                    buf = list(self._alert_buf)
                new = buf[last_alert_idx:]

                # Stat barına dön ve güncelle
                move_up = self._STATS_BAR_HEIGHT + last_alert_idx
                sys.stdout.write(f"\033[{move_up}A")
                for line in self._build_stats_bar():
                    sys.stdout.write("\033[2K" + line + "\n")

                # Mevcut alert satırlarını geç
                if last_alert_idx > 0:
                    sys.stdout.write(f"\033[{last_alert_idx}B")

                # Yeni alertleri yaz
                for line in new:
                    sys.stdout.write("\033[2K" + line + "\n")
                    last_alert_idx += 1

                sys.stdout.flush()

    # ══════════════════════════════════════════════════════════════
    #  BAŞLAT & DURDUR
    # ══════════════════════════════════════════════════════════════

    def start_sniffing(self):
        clear_screen()
        print(C["banner"] + BANNER + R)
        hline()

        print(C["title"] + "  Aktif Moduller:" + R)
        for key, enabled in [
            ("opt_dos",  self.module_dos),
            ("opt_port", self.module_portscan),
            ("opt_dpi",  self.module_dpi),
            ("opt_arp",  self.module_arp),
            ("opt_icmp", self.module_icmp),
            ("opt_http", self.module_http),
            ("opt_dns",  self.module_dns),
            ("opt_ips",  self.module_ips),
        ]:
            icon  = C["on"]  + " [+] " if enabled else C["dim"] + " [-] "
            label = (C["on"] if enabled else C["dim"]) + self.t(key) + R
            print(icon + label)

        if self.whitelist:
            print(C["wl"] + f"\n  Whitelist: {len(self.whitelist)} IP atlanacak." + R)

        print()
        print(C["key"]  + "  " + self.t("starting").format(self.iface_display or self.interface) + R)
        print(C["info"] + "  " + self.t("stop_msg") + R)
        print()

        self.running    = True
        self.start_time = time.time()

        threading.Thread(target=self._reset_counters_worker, daemon=True).start()
        threading.Thread(target=self._dashboard_worker,      daemon=True).start()

        try:
            sniff(iface=self.interface, prn=self.packet_analyzer, store=0)
        except PermissionError:
            print(C["err"] + "\n  " + self.t("sniff_err_perm") + R)
        except OSError as e:
            err = str(e).lower()
            if any(k in err for k in ("no such device", "network", "interface")):
                print(C["err"] + "\n  " + self.t("sniff_err_dev") + R)
            else:
                print(C["err"] + "\n  " + self.t("sniff_err_gen").format(e) + R)
        except Exception as e:
            print(C["err"] + "\n  " + self.t("sniff_err_gen").format(e) + R)
        finally:
            self.running = False
            time.sleep(0.9)   # dashboard son güncellemeyi yapsın

    def reset_session(self):
        """Yeni oturum için tüm sayaçları sıfırla."""
        self.stat_packets    = 0
        self.stat_alerts     = 0
        self.stat_wl_skipped = 0
        self.banned_ips.clear()
        self._alert_buf.clear()
        self.ip_alert_count.clear()
        self.last_alert_time.clear()
        self.syn_counter.clear()
        self.port_scan_tracker.clear()
        self.icmp_counter.clear()
        self.http_counter.clear()
        self.dns_tracker.clear()
        self.mac_ip_mapping.clear()

    def show_session_summary(self):
        """Oturum bittikten sonra detaylı özet göster."""
        elapsed = time.time() - self.start_time if self.start_time else 0
        with self._lock:
            top5 = sorted(self.ip_alert_count.items(),
                          key=lambda x: x[1], reverse=True)[:5]

        print()
        hline("=")
        print(C["title"] + f"  {self.t('sum_title')}" + R)
        hline("-")
        print(C["key"]  + f"  {self.t('sum_duration'):.<30}" + C["stat"]  + fmt_duration(elapsed) + R)
        print(C["key"]  + f"  {self.t('sum_packets'):.<30}"  + C["stat"]  + f"{self.stat_packets:,}" + R)
        print(C["key"]  + f"  {self.t('sum_alerts'):.<30}"   + C["alert"] + str(self.stat_alerts) + R)
        print(C["key"]  + f"  {self.t('sum_banned'):.<30}"   + C["ban"]   + str(len(self.banned_ips)) + R)
        if self.whitelist:
            print(C["key"] + f"  {self.t('sum_wl'):.<30}" + C["wl"] + str(self.stat_wl_skipped) + R)

        if top5:
            print()
            print(C["key"] + f"  {self.t('sum_top')}:" + R)
            for rank, (ip, cnt) in enumerate(top5, 1):
                geo = ""
                if _HAS_REQUESTS:
                    geo = geo_lookup(ip)
                geo_str = f"  ({geo})" if geo else ""
                print(C["hot"] + f"    {rank}. {ip:<18}" + C["dim"] + f"{cnt} uyari" + C["info"] + geo_str + R)
        else:
            print(C["ok"] + self.t("sum_no_attack") + R)

        print()
        print(C["dim"] + f"  {self.t('sum_log').format(self.log_file)}" + R)
        hline("=")


# ══════════════════════════════════════════════════════════════════
#  MENÜ FONKSİYONLARI
# ══════════════════════════════════════════════════════════════════

def draw_main_header(hunter: ThreatHunterService):
    print(C["banner"] + BANNER + R)
    print(C["title"] + f"  {hunter.t('menu_title')}" + R)
    print(C["sub"]   + f"  {hunter.t('dev_by')}"     + R)
    hline()


def draw_main_menu(hunter: ThreatHunterService):
    t = hunter.t

    def badge(on: bool) -> str:
        return (C["on"]  + f" [+] {t('state_on')} " + R if on
                else C["off"] + f" [-] {t('state_off')} " + R)

    iface_str = (
        C["iface"] + (hunter.iface_display or hunter.interface) + R
        if hunter.interface else C["off"] + t("no_iface") + R
    )
    wl_str   = C["wl"]  + f"({len(hunter.whitelist)} IP)" + R
    thr_str  = (C["dim"] +
                f"DoS:{hunter.DOS_THRESHOLD} Port:{hunter.PORTSCAN_THRESHOLD} "
                f"ICMP:{hunter.ICMP_THRESHOLD} HTTP:{hunter.HTTP_THRESHOLD}" + R)

    print()
    # AYARLAR
    print(C["dim"] + "  +-- AYARLAR " + "-" * 51 + R)
    print(C["key"] + "  | [1] " + C["menu"] + f"  {t('opt_lang'):<36}"     + C["iface"] + f"[{hunter.lang}]" + R)
    print(C["key"] + "  | [2] " + C["menu"] + f"  {t('opt_iface'):<36}"    + iface_str)
    print(C["key"] + "  | [3] " + C["menu"] + f"  {t('opt_whitelist'):<36}" + wl_str)
    print(C["key"] + "  | [4] " + C["menu"] + f"  {t('opt_threshold'):<36}" + thr_str)

    # MODÜLLER
    print(C["dim"] + "  +-- MODULLER " + "-" * 50 + R)
    print(C["key"] + "  | [5] " + C["menu"] + f"  {t('opt_dos'):<36}"   + badge(hunter.module_dos))
    print(C["key"] + "  | [6] " + C["menu"] + f"  {t('opt_port'):<36}"  + badge(hunter.module_portscan))
    print(C["key"] + "  | [7] " + C["menu"] + f"  {t('opt_dpi'):<36}"   + badge(hunter.module_dpi))
    print(C["key"] + "  | [8] " + C["menu"] + f"  {t('opt_arp'):<36}"   + badge(hunter.module_arp))
    print(C["key"] + "  | [9] " + C["menu"] + f"  {t('opt_icmp'):<36}"  + badge(hunter.module_icmp))
    print(C["key"] + "  |[10] " + C["menu"] + f"  {t('opt_http'):<36}"  + badge(hunter.module_http))
    if _HAS_DNS:
        print(C["key"] + "  |[11] " + C["menu"] + f"  {t('opt_dns'):<36}" + badge(hunter.module_dns))
    else:
        print(C["dim"] + "  |[11]   " + t("opt_dns") + " (scapy DNS layer yok)" + R)

    # IPS
    print(C["dim"] + "  +-- IPS " + "-" * 55 + R)
    print(C["key"] + "  |[12] " + C["menu"] + f"  {t('opt_ips'):<36}"  + badge(hunter.module_ips))

    # EYLEMLER
    print(C["dim"] + "  +" + "-" * 62 + R)
    print()
    hline("-")
    print(C["go"] + Style.BRIGHT + "  [13]  " + C["menu"] + t("opt_start") + R)
    print(C["back"]              + "   [0]  " + C["menu"] + t("opt_exit")  + R)
    hline()


# ── Ağ Kartı Seçimi ───────────────────────────────────────────────

def menu_iface(hunter: ThreatHunterService):
    while True:
        clear_screen()
        t = hunter.t
        print(C["banner"] + BANNER + R)
        section_header(t("iface_title"))
        print(C["dim"] + "  " + t("iface_hint") + R)
        print()

        ifaces = get_interfaces()
        if not ifaces:
            print(C["err"] + "  " + t("iface_none") + R)
            pause(t)
            return

        for idx, (scapy_name, display_name) in enumerate(ifaces):
            selected = hunter.interface == scapy_name
            arrow    = C["ok"] + " >>" + R if selected else "   "
            nc       = C["ok"] if selected else C["key"]
            lc       = C["ok"] if selected else C["menu"]
            print(f"{arrow} {nc}[{idx}]{R}  {lc}{display_name}{R}")
            if display_name != scapy_name:
                print(C["dim"] + f"         {scapy_name}" + R)

        print()
        hline("-")
        print(C["back"] + "  [0]  " + C["menu"] + t("back") + R)
        hline()

        try:
            raw = input(C["key"] + t("iface_prompt") + R).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if raw == "0":
            return
        try:
            sel = int(raw)
            if 0 <= sel < len(ifaces):
                hunter.interface     = ifaces[sel][0]
                hunter.iface_display = ifaces[sel][1]
                print(C["ok"] + "  " + t("iface_ok").format(ifaces[sel][1]) + R)
                time.sleep(1.0)
                return
            else:
                print(C["err"] + "  " + t("iface_err") + R)
                time.sleep(0.8)
        except ValueError:
            print(C["err"] + "  " + t("iface_err") + R)
            time.sleep(0.8)


# ── Whitelist Yönetimi ────────────────────────────────────────────

def menu_whitelist(hunter: ThreatHunterService):
    while True:
        clear_screen()
        t = hunter.t
        print(C["banner"] + BANNER + R)
        section_header(t("wl_title"))
        print(C["dim"] + "  " + t("wl_hint") + R)
        print()

        wl = sorted(hunter.whitelist)
        if wl:
            for idx, ip in enumerate(wl):
                print(C["wl"] + f"  [{idx}]  {ip}" + R)
        else:
            print(C["dim"] + t("wl_empty") + R)

        print()
        hline("-")
        print(C["key"]  + "  [A]  " + C["menu"] + "IP Ekle" + R)
        print(C["err"]  + "  [R]  " + C["menu"] + "IP Sil"  + R)
        print(C["back"] + "  [0]  " + C["menu"] + t("back") + R)
        hline()

        try:
            cmd = input(C["key"] + "  >> " + R).strip().upper()
        except (EOFError, KeyboardInterrupt):
            return

        if cmd == "0":
            return

        elif cmd == "A":
            try:
                ip = input(C["key"] + t("wl_add") + R).strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if is_valid_ip(ip):
                hunter.whitelist.add(ip)
                print(C["ok"] + "  " + t("wl_added").format(ip) + R)
            else:
                print(C["err"] + "  " + t("wl_invalid_ip") + R)
            time.sleep(0.9)

        elif cmd == "R":
            if not wl:
                continue
            try:
                raw = input(C["key"] + t("wl_del") + R).strip()
                idx = int(raw)
                if 0 <= idx < len(wl):
                    ip = wl[idx]
                    hunter.whitelist.discard(ip)
                    print(C["warn"] + "  " + t("wl_removed").format(ip) + R)
                else:
                    print(C["err"] + "  " + t("wl_not_found") + R)
            except (ValueError, EOFError, KeyboardInterrupt):
                print(C["err"] + "  " + t("wl_not_found") + R)
            time.sleep(0.9)


# ── Eşik Değerleri ────────────────────────────────────────────────

def menu_thresholds(hunter: ThreatHunterService):
    while True:
        clear_screen()
        t = hunter.t
        print(C["banner"] + BANNER + R)
        section_header(t("thr_title"))
        print(C["dim"] + "  " + t("thr_hint") + R)
        print()

        rows = [
            ("1", "thr_dos",  "DOS_THRESHOLD",      hunter.DOS_THRESHOLD),
            ("2", "thr_port", "PORTSCAN_THRESHOLD",  hunter.PORTSCAN_THRESHOLD),
            ("3", "thr_icmp", "ICMP_THRESHOLD",      hunter.ICMP_THRESHOLD),
            ("4", "thr_http", "HTTP_THRESHOLD",       hunter.HTTP_THRESHOLD),
        ]
        for num, key, _, val in rows:
            print(C["key"] + f"  [{num}]  " + C["menu"] + f"{t(key):<40}" +
                  C["stat"] + str(val) + R)

        print()
        hline("-")
        print(C["back"] + "  [0]  " + C["menu"] + t("back") + R)
        hline()

        try:
            cmd = input(C["key"] + "  >> " + R).strip()
        except (EOFError, KeyboardInterrupt):
            return
        if cmd == "0":
            return

        matched = [r for r in rows if r[0] == cmd]
        if not matched:
            continue
        _, _, attr, _ = matched[0]

        try:
            raw = input(C["key"] + t("thr_prompt") + R).strip()
            val = int(raw)
            if val <= 0:
                raise ValueError
            setattr(hunter, attr, val)
            print(C["ok"] + "  " + t("thr_ok").format(attr, val) + R)
        except (ValueError, EOFError, KeyboardInterrupt):
            print(C["err"] + "  " + t("thr_err") + R)
        time.sleep(0.8)


# ── Modül Toggle ──────────────────────────────────────────────────

def toggle_module(hunter: ThreatHunterService, attr: str, label_key: str):
    setattr(hunter, attr, not getattr(hunter, attr))
    new = getattr(hunter, attr)
    name = hunter.t(label_key)
    if new:
        print(C["ok"]   + "  " + hunter.t("toggle_on").format(name)  + R)
    else:
        print(C["warn"] + "  " + hunter.t("toggle_off").format(name) + R)
    time.sleep(0.7)


# ── Başlatma Ön Kontrol ───────────────────────────────────────────

def start_hunt(hunter: ThreatHunterService):
    t = hunter.t

    # Ağ kartı kontrolü
    if not hunter.interface:
        print(C["err"] + "\n  " + t("err_iface") + R)
        pause(t)
        return

    # Npcap kontrolü (Windows)
    if not check_npcap():
        print(C["err"] + "\n  " + t("err_npcap") + R)
        print(C["warn"] + t("err_npcap_url") + R)
        pause(t)
        return

    # En az bir modül açık mı?
    if not any([
        hunter.module_dos, hunter.module_portscan, hunter.module_dpi,
        hunter.module_arp, hunter.module_icmp, hunter.module_http, hunter.module_dns,
    ]):
        print(C["err"] + "\n  " + t("err_module") + R)
        pause(t)
        return

    hunter.reset_session()
    hunter.start_sniffing()

    # Sniffing bitti — oturum özeti göster
    hunter.show_session_summary()
    pause(t)


# ══════════════════════════════════════════════════════════════════
#  ANA DÖNGÜ
# ══════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        prog="hunter",
        description="ThreatHunter v5.0 — Autonomous IDS/IPS & Network Analysis",
        epilog="Ornek: python hunter.py --lang EN",
    )
    parser.add_argument(
        "--lang", choices=["TR", "EN"], default="TR",
        metavar="TR|EN", help="Arayuz dili / Interface language  (default: TR)",
    )
    args = parser.parse_args()

    # Yetki kontrolü
    if not is_admin():
        print(C["err"]  + LANG["TR"]["admin_err"] + R)
        print(C["err"]  + LANG["EN"]["admin_err"] + R)
        print(C["warn"] + LANG["TR"]["admin_hint_w"] + R)
        print(C["warn"] + LANG["TR"]["admin_hint_l"] + R)
        sys.exit(1)

    hunter      = ThreatHunterService()
    hunter.lang = args.lang

    def _sigint(sig, frame):
        hunter.running = False
        print(C["warn"] + "\n  " + hunter.t("closing") + R)
        sys.exit(0)

    signal.signal(signal.SIGINT, _sigint)

    # Ana döngü
    while True:
        clear_screen()
        draw_main_header(hunter)
        draw_main_menu(hunter)

        try:
            choice = input(C["key"] + hunter.t("select_prompt") + R).strip()
        except (EOFError, KeyboardInterrupt):
            print(C["warn"] + "\n  " + hunter.t("closing") + R)
            sys.exit(0)

        if   choice == "1":  hunter.lang = "EN" if hunter.lang == "TR" else "TR"
        elif choice == "2":  menu_iface(hunter)
        elif choice == "3":  menu_whitelist(hunter)
        elif choice == "4":  menu_thresholds(hunter)
        elif choice == "5":  toggle_module(hunter, "module_dos",      "opt_dos")
        elif choice == "6":  toggle_module(hunter, "module_portscan", "opt_port")
        elif choice == "7":  toggle_module(hunter, "module_dpi",      "opt_dpi")
        elif choice == "8":  toggle_module(hunter, "module_arp",      "opt_arp")
        elif choice == "9":  toggle_module(hunter, "module_icmp",     "opt_icmp")
        elif choice == "10": toggle_module(hunter, "module_http",     "opt_http")
        elif choice == "11": toggle_module(hunter, "module_dns",      "opt_dns")
        elif choice == "12": toggle_module(hunter, "module_ips",      "opt_ips")
        elif choice == "13": start_hunt(hunter)
        elif choice == "0":
            print(C["warn"] + "  " + hunter.t("closing") + R)
            sys.exit(0)


if __name__ == "__main__":
    main()