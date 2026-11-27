# MiniLanVPN

**Sunucusuz P2P Sanal LAN (Windows 10/11)** | **Serverless P2P Virtual LAN (Windows 10/11)**

---

## 🇹🇷 Türkçe

**MiniLanVPN**, farklı evlerdeki bilgisayarları tek bir yerel ağdaymış (`10.10.0.x`) gibi birbirine bağlayan, kurulumsuz ve sunucusuz bir P2P sanal LAN uygulamasıdır. WebRTC (`libdatachannel`) ve `Wintun` sürücüsü kullanır.

### Özellikler
- **Sunucusuz P2P Bağlantı:** Davet/Yanıt kodunu kopyalayıp yapıştırarak doğrudan tünel kurar.
- **Otomatik Mesh:** 3+ kişi bağlandığında diğer oyuncularla otomatik tünel açar.
- **LAN Keşfi:** IPv4 Broadcast (`255.255.255.255`, `10.10.0.255`) ve Multicast (`224.0.0.0/4`) paketlerini iletir.
- **Opsiyonel TURN Desteği:** Katı NAT/CGNAT arkasındaki bağlantılar için kendi TURN sunucunuzu (ör. Metered.ca / coturn) ekleyebilirsiniz.
- **Anlık Ping (ms) & Trafik Sayacı:** Bağlı oyuncuların gecikmesini ve `TX/RX` veri aktarımını gösterir.
- **6 Dil Desteği:** Türkçe, English, Kurdî, Deutsch, Español, Français.
- **Ayarları Kaydetme:** Takma ad, TURN bilgileri ve dil tercihi `minilan.ini` dosyasına kaydedilir.

### Kullanım
1. [Releases](../../releases) sayfasından `MiniLanVPN-win64.zip` dosyasını indirip bir klasöre çıkarın.
2. `MiniLanVPN.exe` dosyasını **Yönetici olarak** çalıştırın.
3. **Oda Kur / Davet Et** sekmesinden davet kodu üretip arkadaşınıza gönderin; arkadaşınızın yanıt kodunu yapıştırıp bağlanın.

---

## 🇬🇧 English

**MiniLanVPN** is a lightweight, serverless P2P virtual LAN tool for Windows 10/11 that connects remote PCs into a single virtual subnet (`10.10.0.x`) using WebRTC (`libdatachannel`) and `Wintun`.

### Features
- **Serverless P2P:** Connect directly by exchanging Invite/Answer codes.
- **Auto Mesh:** Automatically establishes peer-to-peer tunnels between 3+ players.
- **LAN Discovery:** Forwards IPv4 Broadcast (`255.255.255.255`, `10.10.0.255`) and Multicast (`224.0.0.0/4`) packets.
- **Optional TURN Support:** Add your own TURN server (e.g., Metered.ca / coturn) for strict NAT/CGNAT networks.
- **Live Ping (ms) & Traffic Stats:** Displays real-time RTT latency and `TX/RX` throughput.
- **Multi-Language:** Türkçe, English, Kurdî, Deutsch, Español, Français.
- **Persistent Settings:** Saves nickname, TURN credentials, and language to `minilan.ini`.

### Usage
1. Download `MiniLanVPN-win64.zip` from [Releases](../../releases) and extract it.
2. Run `MiniLanVPN.exe` as **Administrator**.
3. Generate an invite code in **Host / Invite**, send it to your friend, and paste their answer code to connect.
