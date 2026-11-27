#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <d3d11.h>
#include <compressapi.h>
#include <wincrypt.h>

#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <atomic>
#include <thread>
#include <random>
#include <sstream>
#include <functional>
#include <chrono>
#include <cstring>
#include <fstream>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include "wintun.h"
#include <rtc/rtc.hpp>

// ============================================================================
// Wintun Dinamik Yükleme
// ============================================================================
static WINTUN_CREATE_ADAPTER_FUNC* WintunCreateAdapter;
static WINTUN_CLOSE_ADAPTER_FUNC* WintunCloseAdapter;
static WINTUN_START_SESSION_FUNC* WintunStartSession;
static WINTUN_END_SESSION_FUNC* WintunEndSession;
static WINTUN_GET_READ_WAIT_EVENT_FUNC* WintunGetReadWaitEvent;
static WINTUN_RECEIVE_PACKET_FUNC* WintunReceivePacket;
static WINTUN_RELEASE_RECEIVE_PACKET_FUNC* WintunReleaseReceivePacket;
static WINTUN_ALLOCATE_SEND_PACKET_FUNC* WintunAllocateSendPacket;
static WINTUN_SEND_PACKET_FUNC* WintunSendPacket;

bool LoadWintun() {
    HMODULE mod = LoadLibraryExW(L"wintun.dll", NULL, LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
    if (!mod) return false;
    WintunCreateAdapter = (WINTUN_CREATE_ADAPTER_FUNC*)GetProcAddress(mod, "WintunCreateAdapter");
    WintunCloseAdapter = (WINTUN_CLOSE_ADAPTER_FUNC*)GetProcAddress(mod, "WintunCloseAdapter");
    WintunStartSession = (WINTUN_START_SESSION_FUNC*)GetProcAddress(mod, "WintunStartSession");
    WintunEndSession = (WINTUN_END_SESSION_FUNC*)GetProcAddress(mod, "WintunEndSession");
    WintunGetReadWaitEvent = (WINTUN_GET_READ_WAIT_EVENT_FUNC*)GetProcAddress(mod, "WintunGetReadWaitEvent");
    WintunReceivePacket = (WINTUN_RECEIVE_PACKET_FUNC*)GetProcAddress(mod, "WintunReceivePacket");
    WintunReleaseReceivePacket = (WINTUN_RELEASE_RECEIVE_PACKET_FUNC*)GetProcAddress(mod, "WintunReleaseReceivePacket");
    WintunAllocateSendPacket = (WINTUN_ALLOCATE_SEND_PACKET_FUNC*)GetProcAddress(mod, "WintunAllocateSendPacket");
    WintunSendPacket = (WINTUN_SEND_PACKET_FUNC*)GetProcAddress(mod, "WintunSendPacket");
    return WintunCreateAdapter && WintunStartSession && WintunReceivePacket && WintunSendPacket;
}

// Siyah CMD penceresi açmadan arka planda ağ komutu çalıştırır
void RunHiddenCommand(const std::string& cmdLine) {
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::string mutableCmd = cmdLine;
    if (CreateProcessA(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

// ============================================================================
// Davet Kodu Sıkıştırma (MSZIP + Base64)
// ============================================================================
std::string EncodeInviteToken(uint8_t peerId, const std::string& sdp) {
    std::vector<uint8_t> raw;
    raw.reserve(1 + sdp.size());
    raw.push_back(peerId);
    raw.insert(raw.end(), sdp.begin(), sdp.end());

    COMPRESSOR_HANDLE compressor = nullptr;
    if (!CreateCompressor(COMPRESS_ALGORITHM_MSZIP, nullptr, &compressor)) return "";

    SIZE_T compSize = 0;
    Compress(compressor, raw.data(), raw.size(), nullptr, 0, &compSize);
    std::vector<uint8_t> compressed(compSize);
    if (!Compress(compressor, raw.data(), raw.size(), compressed.data(), compressed.size(), &compSize)) {
        CloseCompressor(compressor);
        return "";
    }
    compressed.resize(compSize);
    CloseCompressor(compressor);

    DWORD b64Len = 0;
    CryptBinaryToStringA(compressed.data(), static_cast<DWORD>(compressed.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &b64Len);
    std::string b64(b64Len, '\0');
    CryptBinaryToStringA(compressed.data(), static_cast<DWORD>(compressed.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64.data(), &b64Len);
    if (!b64.empty() && b64.back() == '\0') b64.pop_back();

    return "ML1:" + b64;
}

bool DecodeInviteToken(std::string token, uint8_t& outPeerId, std::string& outSdp) {
    while (!token.empty() && (token.front() == ' ' || token.front() == '\r' || token.front() == '\n')) token.erase(token.begin());
    while (!token.empty() && (token.back() == ' ' || token.back() == '\r' || token.back() == '\n')) token.pop_back();

    if (token.rfind("ML1:", 0) != 0) return false;
    std::string b64 = token.substr(4);

    DWORD binLen = 0;
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
        CRYPT_STRING_BASE64, nullptr, &binLen, nullptr, nullptr))
        return false;

    std::vector<uint8_t> compressed(binLen);
    if (!CryptStringToBinaryA(b64.c_str(), static_cast<DWORD>(b64.size()),
        CRYPT_STRING_BASE64, compressed.data(), &binLen, nullptr, nullptr))
        return false;
    compressed.resize(binLen);

    DECOMPRESSOR_HANDLE decompressor = nullptr;
    if (!CreateDecompressor(COMPRESS_ALGORITHM_MSZIP, nullptr, &decompressor)) return false;

    SIZE_T rawSize = 0;
    Decompress(decompressor, compressed.data(), compressed.size(), nullptr, 0, &rawSize);
    std::vector<uint8_t> raw(rawSize);
    if (!Decompress(decompressor, compressed.data(), compressed.size(), raw.data(), raw.size(), &rawSize)) {
        CloseDecompressor(decompressor);
        return false;
    }
    raw.resize(rawSize);
    CloseDecompressor(decompressor);

    if (raw.size() < 2) return false;
    outPeerId = raw[0];
    outSdp.assign(reinterpret_cast<char*>(&raw[1]), raw.size() - 1);
    return true;
}

// ============================================================================
// Ağ ve P2P Durumu
// ============================================================================
struct PeerNode {
    uint8_t id = 0;
    std::shared_ptr<rtc::PeerConnection> pc;
    std::shared_ptr<rtc::DataChannel> dc;
    std::string name;
    int pingMs = -1;
};

constexpr uint8_t FRAME_IPV4 = 0x00;
constexpr uint8_t FRAME_CTRL = 0x01;

rtc::Configuration BuildRtcConfig(const std::string& turnHost, const std::string& turnUser, const std::string& turnPass) {
    rtc::Configuration config;
    config.iceServers.emplace_back("stun:stun.l.google.com:19302");
    config.iceServers.emplace_back("stun:stun.cloudflare.com:3478");
    if (!turnHost.empty()) {
        if (turnHost.rfind("turn:", 0) == 0 || turnHost.rfind("turns:", 0) == 0) {
            config.iceServers.emplace_back(turnHost);
        }
        else if (!turnUser.empty() && !turnPass.empty()) {
            config.iceServers.emplace_back("turn:" + turnUser + ":" + turnPass + "@" + turnHost);
        }
        else {
            config.iceServers.emplace_back("turn:" + turnHost);
        }
    }
    return config;
}

bool TestServerReachable(const std::string& hostPort, bool tcpConnect) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);

    std::string host = hostPort;
    std::string port = tcpConnect ? "80" : "3478";
    size_t colon = hostPort.rfind(':');
    if (colon != std::string::npos) {
        host = hostPort.substr(0, colon);
        port = hostPort.substr(colon + 1);
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = tcpConnect ? SOCK_STREAM : SOCK_DGRAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
        return false;
    }

    bool ok = !tcpConnect;
    if (tcpConnect) {
        SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (s != INVALID_SOCKET) {
            DWORD timeout = 2000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            if (connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0) {
                ok = true;
            }
            closesocket(s);
        }
    }
    freeaddrinfo(res);
    return ok;
}

// ============================================================================
// Çoklu Dil Desteği (TR, EN, KU, DE, ES, FR)
// ============================================================================
enum class Lang { TR = 0, EN, KU, DE, ES, FR };

struct UIStrings {
    const char* subtitle;
    const char* yourIp;
    const char* copyIp;
    const char* copiedToast;
    const char* settingsHeader;
    const char* nickname;
    const char* turnServer;
    const char* turnUser;
    const char* turnPass;
    const char* saveAndCheck;
    const char* testServers;
    const char* testingServers;
    const char* tabHost;
    const char* tabJoin;
    const char* btnGenInvite;
    const char* btnGenInviteBusy;
    const char* sendInviteHint;
    const char* copyInvite;
    const char* pasteAnswerLabel;
    const char* pasteFromClip;
    const char* btnCompleteConn;
    const char* pasteInviteLabel;
    const char* btnGenAnswer;
    const char* btnGenAnswerBusy;
    const char* sendAnswerHint;
    const char* copyAnswer;
    const char* connectedPeers;
    const char* noPeers;
    const char* colPlayer;
    const char* colStatus;
    const char* colPing;
    const char* colAction;
    const char* statusActive;
    const char* statusConnecting;
    const char* btnDisconnect;
    const char* logTitle;
};

const UIStrings& GetStrings(Lang lang) {
    static const UIStrings tr = {
        "| Sunucusuz P2P Sanal LAN", "Senin Sanal IP Adresin:", "IP Kopyala", "Panoya kopyalandi!",
        "Ayarlar (Takma Ad & Opsiyonel TURN)", "Takma Ad", "TURN Sunucu", "Kullanici Adi", "Sifre",
        "Kaydet & Kontrol Et", "Sunuculari Test Et (STUN / TURN)", "Sunucular test ediliyor...",
        "Oda Kur / Davet Et", "Aga Katil (Davet Kodu Gir)",
        "1. Davet Kodu Olustur ve Kopyala", "STUN Bilgileri Toplaniyor...", "Bu kodu arkadasina gonder:", "Davet Kodunu Kopyala",
        "2. Arkadasinin Yanit Kodunu Yapistir:", "Panodan Yapistir", "3. Baglantiyi Tamamla",
        "1. Arkadasinin Davet Kodunu Yapistir:", "2. Yanit Kodu Uret ve Kopyala", "Yanit Kodu Uretiliyor...", "Bu yanit kodunu arkadasina geri gonder:", "Yanit Kodunu Kopyala",
        "Bagli Oyuncular", "Henuz bagli oyuncu yok.", "Oyuncu", "Durum", "Ping", "Islem",
        "AKTIF P2P", "BAGLANIYOR...", "Kes", "Baglanti Gunlugu"
    };
    static const UIStrings en = {
        "| Serverless P2P Virtual LAN", "Your Virtual IP:", "Copy IP", "Copied to clipboard!",
        "Settings (Nickname & Optional TURN)", "Nickname", "TURN Server", "Username", "Password",
        "Save & Validate", "Test Servers (STUN / TURN)", "Testing servers...",
        "Host / Invite", "Join Network",
        "1. Generate & Copy Invite Code", "Gathering STUN Info...", "Send this code to your friend:", "Copy Invite Code",
        "2. Paste Friend's Answer Code:", "Paste", "3. Complete Connection",
        "1. Paste Friend's Invite Code:", "2. Generate & Copy Answer Code", "Generating Answer...", "Send this answer code back:", "Copy Answer Code",
        "Connected Players", "No connected players yet.", "Player", "Status", "Ping", "Action",
        "ACTIVE P2P", "CONNECTING...", "Disconnect", "Connection Log"
    };
    static const UIStrings ku = {
        "| LAN-a Virtual P2P be Server", "IP-ya Te ya Virtual:", "IP Kopi Bike", "Li panoye hat kopikirin!",
        "Mîheng (Nav & TURN-a Vebijarkî)", "Navê Lîstikvan", "Servera TURN", "Navê Bikarhêner", "Şîfre",
        "Tomar & Kontrol Bike", "Serveran Test Bike (STUN / TURN)", "Server tên testkirin...",
        "Ode Veke / Vexwîne", "Tevlî Torê Bibe",
        "1. Koda Vexwendinê Çêke û Kopî Bike", "Agahiyên STUN tên berhevkirin...", "Vê kodê ji hevalê xwe re bişîne:", "Koda Vexwendinê Kopî Bike",
        "2. Koda Bersivê ya Hevalê Xwe Pêve Bike:", "Ji Panoyê Pêve Bike", "3. Girêdanê Temam Bike",
        "1. Koda Vexwendinê Pêve Bike:", "2. Koda Bersivê Çêke û Kopî Bike", "Koda Bersivê tê çêkirin...", "Vê koda bersivê paşde bişîne:", "Koda Bersivê Kopî Bike",
        "Lîstikvanên Girêdayî", "Hêj lîstikvanekî girêdayî tune ye.", "Lîstikvan", "Rewş", "Ping", "Kiryar",
        "P2P ÇALAK", "TÊ GIRÊDAN...", "Qut Bike", "Tomara Girêdanê"
    };
    static const UIStrings de = {
        "| Serverloses P2P Virtuelles LAN", "Deine Virtuelle IP:", "IP Kopieren", "In Zwischenablage kopiert!",
        "Einstellungen (Name & Optionales TURN)", "Spitzname", "TURN-Server", "Benutzername", "Passwort",
        "Speichern & Pruefen", "Server Testen (STUN / TURN)", "Server werden getestet...",
        "Raum Erstellen / Einladen", "Netzwerk Beitreten",
        "1. Einladungscode Erstellen & Kopieren", "STUN-Daten werden gesammelt...", "Sende diesen Code an deinen Freund:", "Einladungscode Kopieren",
        "2. Antwortcode Einfuegen:", "Einfuegen", "3. Verbindung Abschliessen",
        "1. Einladungscode Einfuegen:", "2. Antwortcode Erstellen & Kopieren", "Antwort wird erstellt...", "Sende diesen Antwortcode zurueck:", "Antwortcode Kopieren",
        "Verbundene Spieler", "Noch keine Spieler verbunden.", "Spieler", "Status", "Ping", "Aktion",
        "AKTIV P2P", "VERBINDE...", "Trennen", "Verbindungsprotokoll"
    };
    static const UIStrings es = {
        "| LAN Virtual P2P Sin Servidor", "Tu IP Virtual:", "Copiar IP", "Copiado al portapapeles!",
        "Ajustes (Apodo y TURN Opcional)", "Apodo", "Servidor TURN", "Usuario", "Contrasena",
        "Guardar y Validar", "Probar Servidores (STUN / TURN)", "Probando servidores...",
        "Crear Sala / Invitar", "Unirse a la Red",
        "1. Generar y Copiar Invitacion", "Obteniendo info STUN...", "Envia este codigo a tu amigo:", "Copiar Invitacion",
        "2. Pegar Codigo de Respuesta:", "Pegar", "3. Completar Conexion",
        "1. Pegar Codigo de Invitacion:", "2. Generar y Copiar Respuesta", "Generando respuesta...", "Envia esta respuesta de vuelta:", "Copiar Respuesta",
        "Jugadores Conectados", "Aun no hay jugadores conectados.", "Jugador", "Estado", "Ping", "Accion",
        "P2P ACTIVO", "CONECTANDO...", "Desconectar", "Registro de Conexion"
    };
    static const UIStrings fr = {
        "| LAN Virtuel P2P Sans Serveur", "Votre IP Virtuelle :", "Copier IP", "Copie dans le presse-papiers !",
        "Parametres (Pseudo & TURN Optionnel)", "Pseudo", "Serveur TURN", "Nom d'utilisateur", "Mot de passe",
        "Enregistrer & Verifier", "Tester les Serveurs (STUN / TURN)", "Test des serveurs...",
        "Creer / Inviter", "Rejoindre le Reseau",
        "1. Generer et Copier l'Invitation", "Collecte STUN en cours...", "Envoyez ce code a votre ami :", "Copier l'Invitation",
        "2. Coller le Code de Reponse :", "Coller", "3. Terminer la Connexion",
        "1. Coller le Code d'Invitation :", "2. Generer et Copier la Reponse", "Generation en cours...", "Renvoyez ce code de reponse :", "Copier la Reponse",
        "Joueurs Connectes", "Aucun joueur connecte.", "Joueur", "Statut", "Ping", "Action",
        "P2P ACTIF", "CONNEXION...", "Deconnecter", "Journal de Connexion"
    };

    switch (lang) {
    case Lang::EN: return en;
    case Lang::KU: return ku;
    case Lang::DE: return de;
    case Lang::ES: return es;
    case Lang::FR: return fr;
    default: return tr;
    }
}

void SendControl(const std::shared_ptr<rtc::DataChannel>& dc, const std::string& msg) {
    if (!dc || !dc->isOpen()) return;
    rtc::binary bin(1 + msg.size());
    bin[0] = static_cast<std::byte>(FRAME_CTRL);
    memcpy(bin.data() + 1, msg.data(), msg.size());
    dc->send(bin);
}

// ============================================================================
// DirectX 11 Yardımcıları
// ============================================================================
static ID3D11Device* g_pd3dDevice = nullptr;
static ID3D11DeviceContext* g_pd3dDeviceContext = nullptr;
static IDXGISwapChain* g_pSwapChain = nullptr;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer = nullptr;
    g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    if (pBackBuffer) {
        g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
        pBackBuffer->Release();
    }
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = nullptr; }
}

bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevelArray[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    HRESULT res = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, featureLevelArray, 2,
        D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
    if (res != S_OK) return false;

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg) {
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) return 0;
        if (g_pSwapChain) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, (UINT)LOWORD(lParam), (UINT)HIWORD(lParam), DXGI_FORMAT_UNKNOWN, 0);
            CreateRenderTarget();
        }
        return 0;
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ============================================================================
// Ana Giriş Noktası
// ============================================================================
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int) {
    if (!LoadWintun()) {
        MessageBoxW(nullptr, L"wintun.dll bulunamadi!\nLutfen wintun.dll dosyasini MiniLanVPN.exe ile ayni klasore koyun.", L"MiniLanVPN Hata", MB_ICONERROR);
        return 1;
    }

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(2, 254);
    uint8_t myId = static_cast<uint8_t>(dist(gen));
    std::string myIP = "10.10.0." + std::to_string(myId);

    WINTUN_ADAPTER_HANDLE adapter = WintunCreateAdapter(L"MiniLanVPN", L"MiniLan", NULL);
    if (!adapter) {
        MessageBoxW(nullptr, L"Wintun sanal ag karti olusturulamadi!\nUygulamayi Yonetici olarak calistirdiginizdan emin olun.", L"MiniLanVPN Hata", MB_ICONERROR);
        return 1;
    }

    // Sanal IP, ağ önceliği ve güvenlik duvarı profilini arka planda otomatik ayarla
    RunHiddenCommand("netsh interface ip set address name=\"MiniLanVPN\" static " + myIP + " 255.255.255.0");
    RunHiddenCommand("netsh interface ipv4 set interface \"MiniLanVPN\" metric=1");
    std::thread([]() {
        RunHiddenCommand("powershell -NoProfile -Command \"Set-NetConnectionProfile -InterfaceAlias 'MiniLanVPN' -NetworkCategory Private\"");
        }).detach();

    WINTUN_SESSION_HANDLE session = WintunStartSession(adapter, 0x400000);
    if (!session) {
        WintunCloseAdapter(adapter);
        MessageBoxW(nullptr, L"Wintun oturumu baslatilamadi!", L"MiniLanVPN Hata", MB_ICONERROR);
        return 1;
    }
    HANDLE readEvent = WintunGetReadWaitEvent(session);

    std::atomic<uint64_t> totalTxBytes{ 0 };
    std::atomic<uint64_t> totalRxBytes{ 0 };

    // Log ve Eş Yönetimi
    std::mutex logMutex;
    std::vector<std::string> logs;
    auto addLog = [&](const std::string& msg) {
        std::lock_guard<std::mutex> lock(logMutex);
        logs.push_back(msg);
        if (logs.size() > 100) logs.erase(logs.begin());
        };
    addLog("Sanal ag karti hazir. Yerel IP: " + myIP);

    std::mutex peersMutex;
    std::unordered_map<uint8_t, PeerNode> peers;
    std::atomic<bool> running{ true };
    std::mutex uiStateMutex;
    char turnHostBuf[256] = "";
    char turnUserBuf[128] = "";
    char turnPassBuf[128] = "";
    char myNameBuf[64] = "Oyuncu";
    int currentLangIdx = 0;

    // Ayarları yükle (minilan.ini)
    {
        std::ifstream cfgIn("minilan.ini");
        std::string line;
        while (std::getline(cfgIn, line)) {
            if (line.rfind("name=", 0) == 0) strncpy_s(myNameBuf, line.substr(5).c_str(), _TRUNCATE);
            else if (line.rfind("turn_host=", 0) == 0) strncpy_s(turnHostBuf, line.substr(10).c_str(), _TRUNCATE);
            else if (line.rfind("turn_user=", 0) == 0) strncpy_s(turnUserBuf, line.substr(10).c_str(), _TRUNCATE);
            else if (line.rfind("turn_pass=", 0) == 0) strncpy_s(turnPassBuf, line.substr(10).c_str(), _TRUNCATE);
            else if (line.rfind("lang=", 0) == 0) {
                try {
                    int idx = std::stoi(line.substr(5));
                    if (idx >= 0 && idx <= 5) currentLangIdx = idx;
                } catch (...) {}
            }
        }
    }

    auto getPeerListString = [&]() -> std::string {
        std::lock_guard<std::mutex> lock(peersMutex);
        std::string list;
        for (const auto& [id, node] : peers) {
            if (node.dc && node.dc->isOpen()) {
                if (!list.empty()) list += ",";
                list += std::to_string(id);
            }
        }
        return list;
        };

    std::function<std::shared_ptr<rtc::PeerConnection>(uint8_t, bool, uint8_t)> createMeshPeer;

    auto attachChannelHandlers = [&](uint8_t remoteId, std::shared_ptr<rtc::DataChannel> dc) {
        {
            std::lock_guard<std::mutex> lock(peersMutex);
            peers[remoteId].id = remoteId;
            peers[remoteId].dc = dc;
        }

        dc->onOpen([&, remoteId, dc]() {
            addLog("[BAGLANDI] 10.10.0." + std::to_string(remoteId) + " ile P2P tunel aktif!");
            std::string cleanName;
            {
                std::lock_guard<std::mutex> lock(uiStateMutex);
                cleanName = myNameBuf;
            }
            for (char& c : cleanName) { if (c == '|') c = ' '; }
            if (!cleanName.empty()) {
                SendControl(dc, "HELLO|" + std::to_string(myId) + "|" + std::to_string(remoteId) + "|" + cleanName);
            }
            std::string existing = getPeerListString();
            if (!existing.empty()) {
                SendControl(dc, "PEERS|" + std::to_string(myId) + "|" + std::to_string(remoteId) + "|" + existing);
            }
            });

        dc->onClosed([&, remoteId]() {
            addLog("[KOPTU] 10.10.0." + std::to_string(remoteId) + " baglantisi kapandi.");
            std::lock_guard<std::mutex> lock(peersMutex);
            peers.erase(remoteId);
            });

        dc->onMessage([&, session](rtc::message_variant data) {
            if (!std::holds_alternative<rtc::binary>(data)) return;
            const auto& bin = std::get<rtc::binary>(data);
            if (bin.size() < 2) return;

            uint8_t frameType = static_cast<uint8_t>(bin[0]);

            if (frameType == FRAME_IPV4) {
                DWORD pktSize = static_cast<DWORD>(bin.size() - 1);
                BYTE* pkt = WintunAllocateSendPacket(session, pktSize);
                if (pkt) {
                    memcpy(pkt, bin.data() + 1, pktSize);
                    WintunSendPacket(session, pkt);
                    totalRxBytes.fetch_add(pktSize, std::memory_order_relaxed);
                }
                return;
            }

            if (frameType == FRAME_CTRL) {
                std::string msg(reinterpret_cast<const char*>(bin.data() + 1), bin.size() - 1);
                size_t p1 = msg.find('|');
                size_t p2 = (p1 != std::string::npos) ? msg.find('|', p1 + 1) : std::string::npos;
                size_t p3 = (p2 != std::string::npos) ? msg.find('|', p2 + 1) : std::string::npos;
                if (p3 == std::string::npos) return;

                std::string cmd = msg.substr(0, p1);
                uint8_t srcId = 0;
                uint8_t dstId = 0;
                try {
                    srcId = static_cast<uint8_t>(std::stoi(msg.substr(p1 + 1, p2 - p1 - 1)));
                    dstId = static_cast<uint8_t>(std::stoi(msg.substr(p2 + 1, p3 - p2 - 1)));
                }
                catch (...) {
                    return;
                }
                std::string body = msg.substr(p3 + 1);

                if (dstId != myId && dstId != 0) {
                    std::shared_ptr<rtc::DataChannel> nextHop;
                    {
                        std::lock_guard<std::mutex> lock(peersMutex);
                        if (peers.count(dstId)) nextHop = peers[dstId].dc;
                    }
                    if (nextHop) SendControl(nextHop, msg);
                    return;
                }

                if (cmd == "HELLO") {
                    std::lock_guard<std::mutex> lock(peersMutex);
                    if (peers.count(srcId)) peers[srcId].name = body;
                }
                else if (cmd == "PING") {
                    std::shared_ptr<rtc::DataChannel> replyDc;
                    {
                        std::lock_guard<std::mutex> lock(peersMutex);
                        if (peers.count(srcId)) replyDc = peers[srcId].dc;
                    }
                    if (replyDc) SendControl(replyDc, "PONG|" + std::to_string(myId) + "|" + std::to_string(srcId) + "|" + body);
                }
                else if (cmd == "PONG") {
                    try {
                        long long sentMs = std::stoll(body);
                        long long nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now().time_since_epoch()).count();
                        int rtt = static_cast<int>(nowMs - sentMs);
                        if (rtt >= 0 && rtt < 60000) {
                            std::lock_guard<std::mutex> lock(peersMutex);
                            if (peers.count(srcId)) peers[srcId].pingMs = rtt;
                        }
                    }
                    catch (...) {}
                }
                else if (cmd == "PEERS") {
                    std::stringstream ss(body);
                    std::string item;
                    while (std::getline(ss, item, ',')) {
                        if (item.empty()) continue;
                        uint8_t candidateId = static_cast<uint8_t>(std::stoi(item));
                        if (candidateId == myId) continue;

                        bool shouldInitiate = false;
                        {
                            std::lock_guard<std::mutex> lock(peersMutex);
                            if (!peers.count(candidateId)) {
                                peers[candidateId] = PeerNode{ candidateId, nullptr, nullptr };
                                if (myId < candidateId) shouldInitiate = true;
                            }
                        }
                        if (shouldInitiate) {
                            addLog("[OTOMATIK MESH] 10.10.0." + std::to_string(candidateId) + " ile tunel kuruluyor...");
                            auto pc = createMeshPeer(candidateId, true, srcId);
                            std::lock_guard<std::mutex> lock(peersMutex);
                            peers[candidateId].pc = pc;
                        }
                    }
                }
                else if (cmd == "RELAY_OFFER") {
                    try {
                        auto pc = createMeshPeer(srcId, false, remoteId);
                        {
                            std::lock_guard<std::mutex> lock(peersMutex);
                            peers[srcId] = PeerNode{ srcId, pc, nullptr };
                        }
                        pc->setRemoteDescription(rtc::Description(body, "offer"));
                    }
                    catch (const std::exception& e) {
                        addLog("[HATA] RELAY_OFFER islenemedi: " + std::string(e.what()));
                    }
                }
                else if (cmd == "RELAY_ANSWER") {
                    std::shared_ptr<rtc::PeerConnection> pc;
                    {
                        std::lock_guard<std::mutex> lock(peersMutex);
                        if (peers.count(srcId)) pc = peers[srcId].pc;
                    }
                    if (pc) {
                        try {
                            pc->setRemoteDescription(rtc::Description(body, "answer"));
                        }
                        catch (const std::exception& e) {
                            addLog("[HATA] RELAY_ANSWER islenemedi: " + std::string(e.what()));
                        }
                    }
                }
            }
            });
        };

    createMeshPeer = [&](uint8_t targetId, bool isOfferer, uint8_t relayPeerId) -> std::shared_ptr<rtc::PeerConnection> {
        std::string tHost, tUser, tPass;
        {
            std::lock_guard<std::mutex> lock(uiStateMutex);
            tHost = turnHostBuf;
            tUser = turnUserBuf;
            tPass = turnPassBuf;
        }
        auto pc = std::make_shared<rtc::PeerConnection>(BuildRtcConfig(tHost, tUser, tPass));

        pc->onStateChange([&, targetId](rtc::PeerConnection::State state) {
            if (state == rtc::PeerConnection::State::Failed || state == rtc::PeerConnection::State::Closed) {
                std::lock_guard<std::mutex> lock(peersMutex);
                auto it = peers.find(targetId);
                if (it != peers.end() && (!it->second.dc || !it->second.dc->isOpen())) {
                    peers.erase(it);
                    addLog("[HATA] 10.10.0." + std::to_string(targetId) + " P2P baglantisi basarisiz.");
                }
            }
            });

        pc->onGatheringStateChange([&, pc, targetId, isOfferer, relayPeerId](rtc::PeerConnection::GatheringState state) {
            if (state == rtc::PeerConnection::GatheringState::Complete) {
                if (auto desc = pc->localDescription()) {
                    std::shared_ptr<rtc::DataChannel> relayDc;
                    {
                        std::lock_guard<std::mutex> lock(peersMutex);
                        if (peers.count(relayPeerId)) relayDc = peers[relayPeerId].dc;
                    }
                    std::string cmd = isOfferer ? "RELAY_OFFER" : "RELAY_ANSWER";
                    SendControl(relayDc, cmd + "|" + std::to_string(myId) + "|" + std::to_string(targetId) + "|" + std::string(*desc));
                }
            }
            });

        if (isOfferer) {
            rtc::DataChannelInit init;
            init.reliability.unordered = true;
            init.reliability.maxRetransmits = 0;
            attachChannelHandlers(targetId, pc->createDataChannel("lan", init));
        }
        else {
            pc->onDataChannel([&, targetId](std::shared_ptr<rtc::DataChannel> dc) {
                attachChannelHandlers(targetId, dc);
                });
        }
        return pc;
        };

    // Wintun Paket Yönlendirici Thread
    std::thread routeThread([&]() {
        while (running) {
            DWORD pktSize = 0;
            BYTE* pkt = WintunReceivePacket(session, &pktSize);
            if (pkt) {
                if (pktSize >= 20 && (pkt[0] >> 4) == 4) {
                    uint8_t d0 = pkt[16], d1 = pkt[17], d2 = pkt[18], d3 = pkt[19];
                    rtc::binary bin(1 + pktSize);
                    bin[0] = static_cast<std::byte>(FRAME_IPV4);
                    memcpy(bin.data() + 1, pkt, pktSize);

                    bool isBroadcastOrMulticast = (d0 == 10 && d1 == 10 && d2 == 0 && d3 == 255) ||
                        (d0 == 255 && d1 == 255 && d2 == 255 && d3 == 255) ||
                        (d0 >= 224 && d0 <= 239);

                    if (isBroadcastOrMulticast) {
                        std::vector<std::shared_ptr<rtc::DataChannel>> targets;
                        {
                            std::lock_guard<std::mutex> lock(peersMutex);
                            for (auto& [id, node] : peers) {
                                if (node.dc && node.dc->isOpen()) targets.push_back(node.dc);
                            }
                        }
                        for (auto& dc : targets) {
                            dc->send(bin);
                            totalTxBytes.fetch_add(pktSize, std::memory_order_relaxed);
                        }
                    }
                    else if (d0 == 10 && d1 == 10 && d2 == 0 && d3 >= 2 && d3 <= 254) {
                        std::shared_ptr<rtc::DataChannel> targetDc;
                        {
                            std::lock_guard<std::mutex> lock(peersMutex);
                            auto it = peers.find(d3);
                            if (it != peers.end() && it->second.dc && it->second.dc->isOpen())
                                targetDc = it->second.dc;
                        }
                        if (targetDc) {
                            targetDc->send(bin);
                            totalTxBytes.fetch_add(pktSize, std::memory_order_relaxed);
                        }
                    }
                }
                WintunReleaseReceivePacket(session, pkt);
            }
            else if (GetLastError() == ERROR_NO_MORE_ITEMS) {
                WaitForSingleObject(readEvent, 100);
            }
        }
        });

    // ========================================================================
    // Pencere ve ImGui Başlatma
    // ========================================================================
    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L, hInstance, nullptr, nullptr, nullptr, nullptr, L"MiniLanVPNClass", nullptr };
    RegisterClassExW(&wc);
    HWND hwnd = CreateWindowW(wc.lpszClassName, L"MiniLanVPN - P2P Sanal LAN",
        WS_OVERLAPPEDWINDOW, 200, 150, 560, 650, nullptr, nullptr, wc.hInstance, nullptr);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr; // imgui.ini dosyası oluşturma

    // Türkçe ve Kürtçe karakter destekli Segoe UI fontu yükle
    static ImVector<ImWchar> glyphRanges;
    ImFontGlyphRangesBuilder builder;
    builder.AddRanges(io.Fonts->GetGlyphRangesDefault());
    builder.AddText("ğĞüÜşŞıİöÖçÇêÊîÎûÛ");
    builder.BuildRanges(&glyphRanges);
    if (GetFileAttributesA("C:\\Windows\\Fonts\\segoeui.ttf") != INVALID_FILE_ATTRIBUTES) {
        io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 17.0f, nullptr, glyphRanges.Data);
    }
    else {
        io.Fonts->AddFontDefault();
    }

    // Modern Koyu Tema Stili
    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 0.0f;
    style.ChildRounding = 8.0f;
    style.FrameRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.WindowPadding = ImVec2(16, 16);
    style.FramePadding = ImVec2(10, 7);
    style.ItemSpacing = ImVec2(10, 10);

    ImVec4* colors = style.Colors;
    colors[ImGuiCol_WindowBg] = ImVec4(0.09f, 0.10f, 0.12f, 1.00f);
    colors[ImGuiCol_ChildBg] = ImVec4(0.13f, 0.14f, 0.17f, 1.00f);
    colors[ImGuiCol_FrameBg] = ImVec4(0.18f, 0.20f, 0.24f, 1.00f);
    colors[ImGuiCol_FrameBgHovered] = ImVec4(0.22f, 0.25f, 0.30f, 1.00f);
    colors[ImGuiCol_Button] = ImVec4(0.18f, 0.45f, 0.85f, 1.00f);
    colors[ImGuiCol_ButtonHovered] = ImVec4(0.24f, 0.53f, 0.95f, 1.00f);
    colors[ImGuiCol_ButtonActive] = ImVec4(0.14f, 0.38f, 0.75f, 1.00f);
    colors[ImGuiCol_Tab] = ImVec4(0.15f, 0.17f, 0.21f, 1.00f);
    colors[ImGuiCol_TabHovered] = ImVec4(0.24f, 0.53f, 0.95f, 0.80f);
    colors[ImGuiCol_TabSelected] = ImVec4(0.18f, 0.45f, 0.85f, 1.00f);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    // GUI Durum Değişkenleri
    std::atomic<bool> generatingInvite{ false };
    std::atomic<bool> autoCopyInvite{ false };
    char generatedInviteBuf[8192] = "";
    char inputAnswerBuf[8192] = "";
    std::shared_ptr<rtc::PeerConnection> pendingOfferPc;
    std::shared_ptr<rtc::DataChannel> pendingOfferDc;

    std::atomic<bool> generatingAnswer{ false };
    std::atomic<bool> autoCopyAnswer{ false };
    char inputInviteBuf[8192] = "";
    char generatedAnswerBuf[8192] = "";

    float copyToastTimer = 0.0f;
    float pingTimer = 0.0f;
    std::string statusBanner;
    bool statusIsError = false;

    // ========================================================================
    // Ana Render Döngüsü
    // ========================================================================
    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessage(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        if (copyToastTimer > 0.0f) copyToastTimer -= io.DeltaTime;
        pingTimer += io.DeltaTime;
        if (pingTimer >= 2.0f) {
            pingTimer = 0.0f;
            long long nowMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            std::string nowStr = std::to_string(nowMs);
            std::vector<std::pair<uint8_t, std::shared_ptr<rtc::DataChannel>>> openPeers;
            {
                std::lock_guard<std::mutex> lock(peersMutex);
                for (const auto& [id, node] : peers) {
                    if (node.dc && node.dc->isOpen()) openPeers.emplace_back(id, node.dc);
                }
            }
            for (const auto& [id, dc] : openPeers) {
                SendControl(dc, "PING|" + std::to_string(myId) + "|" + std::to_string(id) + "|" + nowStr);
            }
        }

        if (autoCopyInvite.exchange(false)) {
            std::lock_guard<std::mutex> lock(uiStateMutex);
            if (generatedInviteBuf[0] != '\0') {
                ImGui::SetClipboardText(generatedInviteBuf);
                copyToastTimer = 2.0f;
            }
        }
        if (autoCopyAnswer.exchange(false)) {
            std::lock_guard<std::mutex> lock(uiStateMutex);
            if (generatedAnswerBuf[0] != '\0') {
                ImGui::SetClipboardText(generatedAnswerBuf);
                copyToastTimer = 2.0f;
            }
        }

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(io.DisplaySize);
        ImGui::Begin("MainRoot", nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse);

        // 1. Üst Bilgi Kartı (Sanal IP ve Durum)
        const UIStrings& S = GetStrings(static_cast<Lang>(currentLangIdx));
        ImGui::BeginChild("HeaderCard", ImVec2(0, 78), true);
        ImGui::TextColored(ImVec4(0.45f, 0.72f, 1.0f, 1.0f), "MiniLanVPN");
        ImGui::SameLine();
        ImGui::TextDisabled("%s", S.subtitle);
        ImGui::SameLine();
        {
            double txMB = totalTxBytes.load(std::memory_order_relaxed) / (1024.0 * 1024.0);
            double rxMB = totalRxBytes.load(std::memory_order_relaxed) / (1024.0 * 1024.0);
            ImGui::TextDisabled("| TX: %.2f MB  RX: %.2f MB", txMB, rxMB);
        }

        ImGui::Text("%s", S.yourIp);
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.25f, 0.90f, 0.45f, 1.0f), "%s", myIP.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton(S.copyIp)) {
            ImGui::SetClipboardText(myIP.c_str());
            copyToastTimer = 2.0f;
        }
        ImGui::SameLine();
        ImGui::SetNextItemWidth(95);
        const char* langItems[] = { "Turkce", "English", "Kurdi", "Deutsch", "Espanol", "Francais" };
        ImGui::Combo("##lang", &currentLangIdx, langItems, IM_ARRAYSIZE(langItems));
        if (copyToastTimer > 0.0f) {
            ImGui::SameLine();
            ImGui::TextColored(ImVec4(0.25f, 0.90f, 0.45f, 1.0f), "%s", S.copiedToast);
        }
        ImGui::EndChild();

        // Hata / Bilgi Bildirimi
        if (!statusBanner.empty()) {
            ImVec4 col = statusIsError ? ImVec4(1.0f, 0.35f, 0.35f, 1.0f) : ImVec4(0.25f, 0.90f, 0.45f, 1.0f);
            ImGui::TextColored(col, "%s", statusBanner.c_str());
        }

        // Takma Ad ve Opsiyonel TURN Sunucusu (Alt alta)
        if (ImGui::CollapsingHeader(S.settingsHeader)) {
            std::lock_guard<std::mutex> lock(uiStateMutex);
            ImGui::InputTextWithHint(S.nickname, "Oyuncu", myNameBuf, sizeof(myNameBuf));
            ImGui::InputTextWithHint(S.turnServer, "europe.relay.metered.ca:80", turnHostBuf, sizeof(turnHostBuf));
            ImGui::InputTextWithHint(S.turnUser, "TURN Username", turnUserBuf, sizeof(turnUserBuf));
            ImGui::InputTextWithHint(S.turnPass, "TURN Password", turnPassBuf, sizeof(turnPassBuf));

            if (ImGui::Button(S.saveAndCheck, ImVec2(-1, 30))) {
                auto trim = [](char* buf, size_t sz) {
                    std::string s = buf;
                    while (!s.empty() && (s.back() == ' ' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
                    while (!s.empty() && (s.front() == ' ' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
                    strncpy_s(buf, sz, s.c_str(), _TRUNCATE);
                    return s;
                };
                std::string h = trim(turnHostBuf, sizeof(turnHostBuf));
                std::string u = trim(turnUserBuf, sizeof(turnUserBuf));
                std::string p = trim(turnPassBuf, sizeof(turnPassBuf));

                if (!h.empty() && (h.find(' ') != std::string::npos || h.find(':') == std::string::npos)) {
                    statusBanner = "Gecersiz TURN sunucu adresi! Ornek: europe.relay.metered.ca:80";
                    statusIsError = true;
                }
                else if (!h.empty() && (u.empty() || p.empty())) {
                    statusBanner = "TURN icin Kullanici Adi ve Sifre alanlarini da doldurun.";
                    statusIsError = true;
                }
                else {
                    std::ofstream cfgOut("minilan.ini", std::ios::trunc);
                    if (cfgOut.is_open()) {
                        cfgOut << "name=" << myNameBuf << "\n";
                        cfgOut << "turn_host=" << turnHostBuf << "\n";
                        cfgOut << "turn_user=" << turnUserBuf << "\n";
                        cfgOut << "turn_pass=" << turnPassBuf << "\n";
                    }
                    statusBanner = h.empty() ? "Ayarlar kaydedildi (STUN modu)." : "TURN ayarlari dogrulandi ve kaydedildi!";
                    statusIsError = false;
                }
            }
            if (ImGui::Button(S.testServers, ImVec2(-1, 28))) {
                std::string tHost = turnHostBuf;
                statusBanner = S.testingServers;
                statusIsError = false;
                std::thread([&, tHost]() {
                    bool gOk = TestServerReachable("stun.l.google.com:19302", false);
                    bool cOk = TestServerReachable("stun.cloudflare.com:3478", false);
                    addLog(std::string("[TEST] Google STUN: ") + (gOk ? "OK" : "ERISILEMEDI"));
                    addLog(std::string("[TEST] Cloudflare STUN: ") + (cOk ? "OK" : "ERISILEMEDI"));
                    if (!tHost.empty()) {
                        bool tOk = TestServerReachable(tHost, true);
                        addLog("[TEST] TURN (" + tHost + "): " + (tOk ? "OK" : "ERISILEMEDI"));
                        std::lock_guard<std::mutex> lock(uiStateMutex);
                        statusBanner = std::string("Google: ") + (gOk ? "OK" : "HATA") +
                            " | Cloudflare: " + (cOk ? "OK" : "HATA") +
                            " | TURN: " + (tOk ? "OK" : "HATA");
                        statusIsError = !(gOk && cOk && tOk);
                    }
                    else {
                        std::lock_guard<std::mutex> lock(uiStateMutex);
                        statusBanner = std::string("Google STUN: ") + (gOk ? "OK" : "HATA") +
                            " | Cloudflare STUN: " + (cOk ? "OK" : "HATA");
                        statusIsError = !(gOk && cOk);
                    }
                }).detach();
            }
        }

        // 2. Bağlantı Sekmeleri
        if (ImGui::BeginTabBar("ConnectTabs")) {
            // SEKME A: DAVET KODU OLUŞTUR
            if (ImGui::BeginTabItem(S.tabHost)) {
                ImGui::Spacing();
                ImGui::BeginDisabled(generatingInvite);
                if (ImGui::Button(generatingInvite ? S.btnGenInviteBusy : S.btnGenInvite, ImVec2(-1, 36))) {
                    generatingInvite = true;
                    statusBanner.clear();
                    if (pendingOfferPc) pendingOfferPc->close();

                    std::string tHost, tUser, tPass;
                    {
                        std::lock_guard<std::mutex> lock(uiStateMutex);
                        tHost = turnHostBuf;
                        tUser = turnUserBuf;
                        tPass = turnPassBuf;
                    }
                    auto pc = std::make_shared<rtc::PeerConnection>(BuildRtcConfig(tHost, tUser, tPass));

                    rtc::DataChannelInit init;
                    init.reliability.unordered = true;
                    init.reliability.maxRetransmits = 0;
                    auto dc = pc->createDataChannel("lan", init);

                    pendingOfferPc = pc;
                    pendingOfferDc = dc;

                    auto doneFlag = std::make_shared<std::atomic_flag>();
                    pc->onGatheringStateChange([&, pc, doneFlag](rtc::PeerConnection::GatheringState state) {
                        if (state == rtc::PeerConnection::GatheringState::Complete && !doneFlag->test_and_set()) {
                            if (auto desc = pc->localDescription()) {
                                std::string token = EncodeInviteToken(myId, std::string(*desc));
                                {
                                    std::lock_guard<std::mutex> lock(uiStateMutex);
                                    strncpy_s(generatedInviteBuf, token.c_str(), _TRUNCATE);
                                }
                                generatingInvite = false;
                                autoCopyInvite = true;
                                addLog("Davet kodu uretildi ve panoya kopyalandi.");
                            }
                        }
                        });
                }
                ImGui::EndDisabled();

                {
                    std::lock_guard<std::mutex> lock(uiStateMutex);
                    if (generatedInviteBuf[0] != '\0') {
                        ImGui::TextDisabled("%s", S.sendInviteHint);
                        ImGui::InputTextMultiline("##genInvite", generatedInviteBuf, sizeof(generatedInviteBuf), ImVec2(-1, 56), ImGuiInputTextFlags_ReadOnly);
                        if (ImGui::SmallButton(S.copyInvite)) {
                            ImGui::SetClipboardText(generatedInviteBuf);
                            copyToastTimer = 2.0f;
                        }
                    }
                }

                ImGui::Separator();
                ImGui::Text("%s", S.pasteAnswerLabel);
                ImGui::SameLine();
                if (ImGui::SmallButton((std::string(S.pasteFromClip) + "##ans").c_str())) {
                    if (const char* clip = ImGui::GetClipboardText()) {
                        strncpy_s(inputAnswerBuf, clip, _TRUNCATE);
                    }
                }
                ImGui::InputText("##inAnswer", inputAnswerBuf, sizeof(inputAnswerBuf));

                ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.16f, 0.62f, 0.32f, 1.00f));
                ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.20f, 0.72f, 0.38f, 1.00f));
                if (ImGui::Button(S.btnCompleteConn, ImVec2(-1, 36))) {
                    uint8_t remoteId = 0;
                    std::string answerSdp;
                    if (!pendingOfferPc || !pendingOfferDc) {
                        statusBanner = "Once 'Davet Kodu Olustur' butonuna basin.";
                        statusIsError = true;
                    }
                    else if (!DecodeInviteToken(inputAnswerBuf, remoteId, answerSdp) || remoteId == myId) {
                        statusBanner = "Gecersiz yanit kodu! Tamamini kopyaladiginizdan emin olun.";
                        statusIsError = true;
                    }
                    else {
                        try {
                            {
                                std::lock_guard<std::mutex> lock(peersMutex);
                                peers[remoteId] = PeerNode{ remoteId, pendingOfferPc, pendingOfferDc };
                            }
                            attachChannelHandlers(remoteId, pendingOfferDc);
                            pendingOfferPc->setRemoteDescription(rtc::Description(answerSdp, "answer"));
                            addLog("10.10.0." + std::to_string(remoteId) + " icin tunel baslatiliyor...");

                            pendingOfferPc.reset();
                            pendingOfferDc.reset();
                            generatedInviteBuf[0] = '\0';
                            inputAnswerBuf[0] = '\0';
                            statusBanner = "Tunel kuruluyor, birkac saniye bekleyin...";
                            statusIsError = false;
                        }
                        catch (const std::exception& e) {
                            std::lock_guard<std::mutex> lock(peersMutex);
                            peers.erase(remoteId);
                            statusBanner = std::string("Yanit kodu islenemedi: ") + e.what();
                            statusIsError = true;
                        }
                    }
                }
                ImGui::PopStyleColor(2);
                ImGui::EndTabItem();
            }

            // SEKME B: AĞA KATIL
            if (ImGui::BeginTabItem(S.tabJoin)) {
                ImGui::Spacing();
                ImGui::Text("%s", S.pasteInviteLabel);
                ImGui::SameLine();
                if (ImGui::SmallButton((std::string(S.pasteFromClip) + "##inv").c_str())) {
                    if (const char* clip = ImGui::GetClipboardText()) {
                        strncpy_s(inputInviteBuf, clip, _TRUNCATE);
                    }
                }
                ImGui::InputText("##inInvite", inputInviteBuf, sizeof(inputInviteBuf));

                ImGui::BeginDisabled(generatingAnswer);
                if (ImGui::Button(generatingAnswer ? S.btnGenAnswerBusy : S.btnGenAnswer, ImVec2(-1, 36))) {
                    uint8_t remoteId = 0;
                    std::string offerSdp;
                    if (!DecodeInviteToken(inputInviteBuf, remoteId, offerSdp) || remoteId == myId) {
                        statusBanner = "Gecersiz davet kodu! Lutfen kodu kontrol edin.";
                        statusIsError = true;
                    }
                    else {
                        generatingAnswer = true;
                        statusBanner.clear();

                        std::string tHost, tUser, tPass;
                        {
                            std::lock_guard<std::mutex> lock(uiStateMutex);
                            tHost = turnHostBuf;
                            tUser = turnUserBuf;
                            tPass = turnPassBuf;
                        }
                        auto pc = std::make_shared<rtc::PeerConnection>(BuildRtcConfig(tHost, tUser, tPass));

                        auto doneFlag = std::make_shared<std::atomic_flag>();
                        pc->onGatheringStateChange([&, pc, doneFlag](rtc::PeerConnection::GatheringState state) {
                            if (state == rtc::PeerConnection::GatheringState::Complete && !doneFlag->test_and_set()) {
                                if (auto desc = pc->localDescription()) {
                                    std::string token = EncodeInviteToken(myId, std::string(*desc));
                                    {
                                        std::lock_guard<std::mutex> lock(uiStateMutex);
                                        strncpy_s(generatedAnswerBuf, token.c_str(), _TRUNCATE);
                                    }
                                    generatingAnswer = false;
                                    autoCopyAnswer = true;
                                    addLog("Yanit kodu uretildi ve panoya kopyalandi. Arkadasina gonder.");
                                }
                            }
                            });

                        pc->onDataChannel([&, remoteId](std::shared_ptr<rtc::DataChannel> dc) {
                            attachChannelHandlers(remoteId, dc);
                            });

                        try {
                            {
                                std::lock_guard<std::mutex> lock(peersMutex);
                                peers[remoteId] = PeerNode{ remoteId, pc, nullptr };
                            }
                            pc->setRemoteDescription(rtc::Description(offerSdp, "offer"));
                        }
                        catch (const std::exception& e) {
                            {
                                std::lock_guard<std::mutex> lock(peersMutex);
                                peers.erase(remoteId);
                            }
                            generatingAnswer = false;
                            statusBanner = std::string("Davet kodu islenemedi: ") + e.what();
                            statusIsError = true;
                        }
                    }
                }
                ImGui::EndDisabled();

                {
                    std::lock_guard<std::mutex> lock(uiStateMutex);
                    if (generatedAnswerBuf[0] != '\0') {
                        ImGui::TextDisabled("%s", S.sendAnswerHint);
                        ImGui::InputTextMultiline("##genAnswer", generatedAnswerBuf, sizeof(generatedAnswerBuf), ImVec2(-1, 56), ImGuiInputTextFlags_ReadOnly);
                        if (ImGui::SmallButton(S.copyAnswer)) {
                            ImGui::SetClipboardText(generatedAnswerBuf);
                            copyToastTimer = 2.0f;
                        }
                    }
                }
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }

        ImGui::Spacing();

        // 3. Bağlı Oyuncular Tablosu
        ImGui::Text("%s", S.connectedPeers);
        ImGui::BeginChild("PeersBox", ImVec2(0, 145), true);
        {
            std::lock_guard<std::mutex> lock(peersMutex);
            if (peers.empty()) {
                ImGui::TextDisabled("%s", S.noPeers);
            }
            else if (ImGui::BeginTable("PeersTable", 4, ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn(S.colPlayer);
                ImGui::TableSetupColumn(S.colStatus);
                ImGui::TableSetupColumn(S.colPing);
                ImGui::TableSetupColumn(S.colAction);
                ImGui::TableHeadersRow();

                uint8_t disconnectTarget = 0;
                for (const auto& [id, node] : peers) {
                    ImGui::TableNextRow();
                    std::string peerIp = "10.10.0." + std::to_string(id);
                    std::string displayLabel = node.name.empty() ? peerIp : (node.name + " (" + peerIp + ")");
                    bool isOpen = (node.dc && node.dc->isOpen());

                    ImGui::TableSetColumnIndex(0);
                    ImGui::Text("%s", displayLabel.c_str());

                    ImGui::TableSetColumnIndex(1);
                    if (isOpen)
                        ImGui::TextColored(ImVec4(0.25f, 0.90f, 0.45f, 1.0f), "%s", S.statusActive);
                    else
                        ImGui::TextColored(ImVec4(1.00f, 0.75f, 0.20f, 1.0f), "%s", S.statusConnecting);

                    ImGui::TableSetColumnIndex(2);
                    if (isOpen && node.pingMs >= 0) {
                        ImVec4 pingCol = node.pingMs < 60 ? ImVec4(0.25f, 0.90f, 0.45f, 1.0f)
                            : (node.pingMs < 120 ? ImVec4(1.00f, 0.75f, 0.20f, 1.0f) : ImVec4(1.00f, 0.35f, 0.35f, 1.0f));
                        ImGui::TextColored(pingCol, "%d ms", node.pingMs);
                    }
                    else {
                        ImGui::TextDisabled("-");
                    }

                    ImGui::TableSetColumnIndex(3);
                    std::string btnLabel = std::string(S.copyIp) + "##" + std::to_string(id);
                    if (ImGui::SmallButton(btnLabel.c_str())) {
                        ImGui::SetClipboardText(peerIp.c_str());
                        copyToastTimer = 2.0f;
                    }
                    ImGui::SameLine();
                    std::string discLabel = std::string(S.btnDisconnect) + "##" + std::to_string(id);
                    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.75f, 0.22f, 0.22f, 1.00f));
                    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.90f, 0.30f, 0.30f, 1.00f));
                    if (ImGui::SmallButton(discLabel.c_str())) {
                        disconnectTarget = id;
                    }
                    ImGui::PopStyleColor(2);
                }
                ImGui::EndTable();

                if (disconnectTarget != 0) {
                    auto it = peers.find(disconnectTarget);
                    if (it != peers.end()) {
                        if (it->second.dc) it->second.dc->close();
                        if (it->second.pc) it->second.pc->close();
                        peers.erase(it);
                        addLog("[KESILDI] 10.10.0." + std::to_string(disconnectTarget) + " baglantisi kapatildi.");
                    }
                }
            }
        }
        ImGui::EndChild();

        // 4. Alt Durum Günlüğü
        ImGui::TextDisabled("%s", S.logTitle);
        ImGui::BeginChild("LogBox", ImVec2(0, 0), true);
        {
            std::lock_guard<std::mutex> lock(logMutex);
            for (const auto& line : logs) {
                ImGui::TextUnformatted(line.c_str());
            }
            if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY())
                ImGui::SetScrollHereY(1.0f);
        }
        ImGui::EndChild();

        ImGui::End();

        // Render
        ImGui::Render();
        const float clear_color[4] = { 0.09f, 0.10f, 0.12f, 1.00f };
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        g_pSwapChain->Present(1, 0); // VSync açık (düşük CPU kullanımı)
    }

    // Ayarları kaydet (minilan.ini)
    {
        std::ofstream cfgOut("minilan.ini", std::ios::trunc);
        if (cfgOut.is_open()) {
            cfgOut << "name=" << myNameBuf << "\n";
            cfgOut << "turn_host=" << turnHostBuf << "\n";
            cfgOut << "turn_user=" << turnUserBuf << "\n";
            cfgOut << "turn_pass=" << turnPassBuf << "\n";
            cfgOut << "lang=" << currentLangIdx << "\n";
        }
    }

    // Temizlik
    running = false;
    routeThread.join();

    if (pendingOfferPc) pendingOfferPc->close();
    {
        std::lock_guard<std::mutex> lock(peersMutex);
        for (auto& [id, node] : peers) {
            if (node.dc) node.dc->close();
            if (node.pc) node.pc->close();
        }
        peers.clear();
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    DestroyWindow(hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);

    WintunEndSession(session);
    WintunCloseAdapter(adapter);
    return 0;
}