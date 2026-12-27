#include "util.h"
#include <wincrypt.h>
#include <dpapi.h>
#include <ctime>
#include <bcrypt.h>
#include <algorithm>
#include <cwctype>

std::string utf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string r(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), r.data(), n, nullptr, nullptr);
    return r;
}
std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring r(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), r.data(), n);
    return r;
}
std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}
std::wstring longPath(const std::wstring& p) {
    if (p.rfind(L"\\\\?\\", 0) == 0) return p;
    if (p.rfind(L"\\\\", 0) == 0) return L"\\\\?\\UNC\\" + p.substr(2);
    return L"\\\\?\\" + p;
}
std::wstring fileName(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return i == p.npos ? p : p.substr(i + 1);
}
std::wstring parentDir(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return i == p.npos ? L"" : p.substr(0, i);
}
std::wstring extension(const std::wstring& p) {
    std::wstring f = fileName(p);
    size_t i = f.rfind(L'.');
    return i == f.npos ? L"" : lower(f.substr(i));
}
std::string oneLine(std::string s) {
    for (auto& c : s) if ((unsigned char)c < 32 || c == 127) c = ' ';
    return s;
}
std::string readText(const std::wstring& path) {
    Handle f(CreateFileW(longPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    std::string out;
    if (!f.ok()) return out;
    char buf[65536]; DWORD n = 0;
    while (ReadFile(f.h, buf, sizeof buf, &n, nullptr) && n) out.append(buf, n);
    return out;
}
bool writeText(const std::wstring& path, const std::string& text, bool append) {
    Handle f(CreateFileW(longPath(path).c_str(), append ? FILE_APPEND_DATA : GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                         append ? OPEN_ALWAYS : CREATE_ALWAYS, 0, nullptr));
    DWORD n = 0;
    return f.ok() && WriteFile(f.h, text.data(), (DWORD)text.size(), &n, nullptr) && n == text.size();
}
bool exists(const std::wstring& p) { return GetFileAttributesW(longPath(p).c_str()) != INVALID_FILE_ATTRIBUTES; }
bool makeDirs(const std::wstring& p) {
    if (p.empty() || exists(p)) return !p.empty();
    makeDirs(parentDir(p));
    return CreateDirectoryW(longPath(p).c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}
std::wstring timeStamp() {
    SYSTEMTIME t; GetLocalTime(&t);
    wchar_t b[32];
    swprintf_s(b, L"%04d-%02d-%02d %02d:%02d", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute);
    return b;
}
std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> r;
    size_t a = 0;
    for (;;) {
        size_t b = s.find(sep, a);
        r.push_back(s.substr(a, b == s.npos ? b : b - a));
        if (b == s.npos) return r;
        a = b + 1;
    }
}

Sha256::Sha256() { ok_ = BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, (BCRYPT_HASH_HANDLE*)&h_, nullptr, 0, nullptr, 0, 0) == 0; }
Sha256::~Sha256() { if (h_) BCryptDestroyHash(h_); }
void Sha256::add(const void* d, size_t n) { if (ok_ && n) ok_ = BCryptHashData(h_, (PUCHAR)d, (ULONG)n, 0) == 0; }
std::string Sha256::hex() {
    unsigned char o[32];
    if (!ok_ || BCryptFinishHash(h_, o, 32, 0) != 0) return {};
    std::string r;
    for (unsigned char b : o) { r += "0123456789abcdef"[b >> 4]; r += "0123456789abcdef"[b & 15]; }
    return r;
}

static const std::string LOCKED = "locked:";
std::string lockSecret(const std::string& p) {
    DATA_BLOB in{(DWORD)p.size(), (BYTE*)p.data()}, out{};
    if (p.empty() || !CryptProtectData(&in, L"Vigil Hawk", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return {};
    std::string r = LOCKED;
    for (DWORD i = 0; i < out.cbData; i++) { r += "0123456789abcdef"[out.pbData[i] >> 4]; r += "0123456789abcdef"[out.pbData[i] & 15]; }
    LocalFree(out.pbData);
    return r;
}
bool unlockSecret(const std::string& s, std::string& plain) {
    plain.clear();
    if (s.rfind(LOCKED, 0) != 0) return false;
    std::string b;
    for (size_t i = LOCKED.size(); i + 1 < s.size(); i += 2) {
        if (!isxdigit((unsigned char)s[i]) || !isxdigit((unsigned char)s[i + 1])) return false;
        b += (char)strtol(s.substr(i, 2).c_str(), nullptr, 16);
    }
    DATA_BLOB in{(DWORD)b.size(), (BYTE*)b.data()}, out{};
    if (b.empty() || !CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    plain.assign((char*)out.pbData, out.cbData);
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return true;
}

std::wstring pickDataDir(const std::wstring& dir, const std::wstring& fallback) {
    std::wstring d = dir + L"\\data", probe = d + L"\\write-test-" + std::to_wstring(GetCurrentProcessId()) + L".tmp";
    if (makeDirs(d) && Handle(CreateFileW(longPath(probe).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr)).ok()) return d;
    if (!fallback.empty()) return fallback;
    std::wstring b(32767, 0);
    b.resize(GetEnvironmentVariableW(L"LOCALAPPDATA", b.data(), (DWORD)b.size()));
    return b.empty() ? d : b + L"\\Vigil Hawk";
}
bool Config::setKey(const wchar_t* name, const std::string& text) {
    std::string k = text, back;
    std::erase_if(k, [](char c) { return isspace((unsigned char)c) != 0; });
    if (k.size() < 20 || k.size() > 128) return false;
    for (char c : k) if (!isalnum((unsigned char)c) && c != '-' && c != '_') return false;
    std::string l = lockSecret(k);
    if (!unlockSecret(l, back) || back != k || !WritePrivateProfileStringW(L"keys", name, wide(l).c_str(), iniPath().c_str())) return false;
    load(dataDir);
    return true;
}

int ClamDb::daysOld() const { return built ? (int)std::max(0LL, (time(nullptr) - built) / 86400) : 0; }
// Signature files start with "ClamAV-VDB:26 Dec 2026 06-27 +0000:28222:..."
ClamDb readClamDb(const std::wstring& dir) {
    ClamDb best;
    best.dir = dir;
    if (!exists(dir + L"\\main.cvd") && !exists(dir + L"\\main.cld")) return best;
    for (auto n : {L"\\daily.cvd", L"\\daily.cld"}) {
        Handle f(CreateFileW((dir + n).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
        char b[256]; DWORD got = 0;
        if (!f.ok() || !ReadFile(f.h, b, sizeof b, &got, nullptr)) continue;
        auto v = split(std::string(b, got), ':');
        if (v.size() < 4 || v[0] != "ClamAV-VDB" || v[1].size() < 11 || atoi(v[2].c_str()) <= best.version) continue;
        best.version = atoi(v[2].c_str());
        best.date = wide(oneLine(v[1].substr(0, 11)));
        size_t m = std::string("JanFebMarAprMayJunJulAugSepOctNovDec").find(v[1].substr(3, 3));
        tm t{}; t.tm_mday = atoi(v[1].c_str()); t.tm_mon = m == std::string::npos ? 0 : (int)m / 3; t.tm_year = atoi(v[1].c_str() + 7) - 1900;
        best.built = m == std::string::npos ? 0 : _mkgmtime(&t);
    }
    return best;
}

static std::wstring iniGet(const std::wstring& f, const wchar_t* s, const wchar_t* k, const wchar_t* d) {
    wchar_t b[2048];
    GetPrivateProfileStringW(s, k, d, b, 2048, f.c_str());
    return b;
}
void Config::load(const std::wstring& dir) {
    dataDir = dir;
    makeDirs(dir);
    std::wstring f = iniPath();
    if (!exists(f)) {
        std::wstring t =
            L"\xFEFF; Vigil Hawk settings. Save this file, then switch back to Vigil Hawk: it reloads by itself.\r\n"
            L"; Only file fingerprints (SHA-256) are ever sent online, never the files.\r\n\r\n"
            L"[keys]\r\n"
            L"; Paste a key after the = sign. Vigil Hawk encrypts it for your Windows account the next time it reads this file.\r\n"
            L"; Free key: https://www.virustotal.com/gui/join-us (personal, non-commercial use)\r\n"
            L"virustotal=\r\n"
            L"; Free key: https://auth.abuse.ch/\r\n"
            L"malwarebazaar=\r\n\r\n"
            L"[engine]\r\n"
            L"; Leave empty to look in the clamav folder beside Vigil Hawk, Program Files\\ClamAV and PATH\r\n"
            L"clamscan=\r\n"
            L"online=1\r\n"
            L"; The free VirusTotal key allows 4 lookups a minute\r\n"
            L"virustotal_per_scan=20\r\n\r\n"
            L"[interface]\r\nsound=1\r\nscanlines=1\r\nraytracing=1\r\n";
        writeText(f, std::string((const char*)t.data(), t.size() * 2));
    }
    auto key = [&](const wchar_t* k, bool& locked) {
        std::string s = utf8(iniGet(f, L"keys", k, L"")), plain;
        locked = false;
        if (s.rfind(LOCKED, 0) == 0) {
            locked = !unlockSecret(s, plain);
            s = plain;
        } else if (!s.empty()) {        // freshly pasted: only replaced once the encrypted copy is known to work
            std::string l = lockSecret(s);
            if (unlockSecret(l, plain) && plain == s) WritePrivateProfileStringW(L"keys", k, wide(l).c_str(), f.c_str());
        }
        // Header values: anything but plain key characters is dropped.
        std::erase_if(s, [](char c) { return !isalnum((unsigned char)c) && c != '-' && c != '_'; });
        return s;
    };
    vtKey = key(L"virustotal", vtLocked);
    mbKey = key(L"malwarebazaar", mbLocked);
    online = GetPrivateProfileIntW(L"engine", L"online", 1, f.c_str()) != 0;
    vtPerScan = std::clamp((int)GetPrivateProfileIntW(L"engine", L"virustotal_per_scan", 20, f.c_str()), 0, 500);
    sound = GetPrivateProfileIntW(L"interface", L"sound", 1, f.c_str()) != 0;
    scanlines = GetPrivateProfileIntW(L"interface", L"scanlines", 1, f.c_str()) != 0;
    rayTracing = GetPrivateProfileIntW(L"interface", L"raytracing", 1, f.c_str()) != 0;

    clamPath = iniGet(f, L"engine", L"clamscan", L"");
    if (clamPath.empty() || !exists(clamPath)) {
        clamPath.clear();
        wchar_t b[MAX_PATH];
        std::wstring me(4096, 0);
        me.resize(GetModuleFileNameW(nullptr, me.data(), (DWORD)me.size()));
        std::wstring carried = parentDir(me) + L"\\clamav\\clamscan.exe";
        ExpandEnvironmentStringsW(L"%ProgramFiles%\\ClamAV\\clamscan.exe", b, MAX_PATH);
        if (exists(carried)) clamPath = carried;
        else if (exists(b)) clamPath = b;
        // Explicit PATH search, so an exe dropped in the current folder is never picked up.
        else {
            std::wstring path(32767, 0);
            path.resize(GetEnvironmentVariableW(L"PATH", path.data(), (DWORD)path.size()));
            if (!path.empty() && SearchPathW(path.c_str(), L"clamscan.exe", nullptr, MAX_PATH, b, nullptr)) clamPath = b;
        }
    }
    clamDb = {};
    if (!clamPath.empty()) {        // Vigil Hawk's own updates, unless ClamAV's folder is newer
        clamDb = readClamDb(parentDir(clamPath) + L"\\database");
        auto mine = readClamDb(ownDb());
        if (mine.version && mine.version >= clamDb.version) clamDb = mine;
    }
    clamHasDb = clamDb.version > 0;
}
void Config::save() const {
    std::wstring f = iniPath();
    auto put = [&](const wchar_t* s, const wchar_t* k, int v) { WritePrivateProfileStringW(s, k, std::to_wstring(v).c_str(), f.c_str()); };
    put(L"engine", L"online", online);
    put(L"engine", L"virustotal_per_scan", vtPerScan);
    put(L"interface", L"sound", sound);
    put(L"interface", L"scanlines", scanlines);
    put(L"interface", L"raytracing", rayTracing);
}
