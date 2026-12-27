#include "scanner.h"
#include <shlobj.h>
#include <tlhelp32.h>
#include <softpub.h>
#include <mscat.h>
#include <algorithm>
#include <cmath>
#include <deque>

// ---------- signatures ----------
static std::wstring signerOrg(HANDLE state) {
    auto* pd = WTHelperProvDataFromStateData(state);
    auto* sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : nullptr;
    auto* ct = sg ? WTHelperGetProvCertFromChain(sg, 0) : nullptr;
    if (!ct || !ct->pCert) return {};
    wchar_t b[512];
    for (const char* oid : {szOID_ORGANIZATION_NAME, szOID_COMMON_NAME})
        if (CertGetNameStringW(ct->pCert, CERT_NAME_ATTR_TYPE, 0, (void*)oid, b, 512) > 1) return b;
    return {};
}
static bool verify(WINTRUST_DATA& wd, std::wstring* publisher) {
    GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd);
    if (r == ERROR_SUCCESS && publisher) *publisher = signerOrg(wd.hWVTStateData);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &act, &wd);
    return r == ERROR_SUCCESS;
}
// A valid signature only proves who signed a file. Adware is often signed too, so only these
// names skip the online lookup. Compared whole, ignoring case and punctuation.
bool isWellKnownPublisher(const std::wstring& name) {
    static const std::set<std::wstring> known = {
        L"microsoftcorporation", L"microsoftwindows", L"googlellc", L"mozillacorporation", L"appleinc", L"adobeinc", L"nvidiacorporation",
        L"intelcorporation", L"advancedmicrodevicesinc", L"advancedmicrodevices", L"gogspzoo", L"valvecorp", L"valvecorporation", L"electronicartsinc", L"epicgamesinc",
        L"ubisoftentertainment", L"blizzardentertainmentinc", L"logitechinc", L"realteksemiconductorcorp", L"dellinc", L"delltechnologiesinc",
        L"hpinc", L"lenovo", L"oracleamericainc", L"discordinc", L"spotifyab", L"githubinc", L"anthropicpbc", L"ciscosystemsinc"};
    std::wstring n;
    for (wchar_t c : name) if (iswalnum(c)) n += (wchar_t)towlower(c);
    return known.count(n) != 0;
}
bool hasValidSignature(const std::wstring& path, std::wstring* publisher) {
    std::wstring lp = longPath(path);
    WINTRUST_FILE_INFO fi{}; fi.cbStruct = sizeof fi; fi.pcwszFilePath = lp.c_str();
    WINTRUST_DATA wd{};
    wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
    if (verify(wd, publisher)) return true;

    // Most Windows components are signed through a separate catalog.
    Handle f(CreateFileW(lp.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr));
    HCATADMIN ca = nullptr;
    if (!f.ok() || !CryptCATAdminAcquireContext2(&ca, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) return false;
    BYTE hash[64]; DWORD n = sizeof hash;
    bool ok = false;
    if (CryptCATAdminCalcHashFromFileHandle2(ca, f.h, &n, hash, 0)) {
        if (HCATINFO ci = CryptCATAdminEnumCatalogFromHash(ca, hash, n, 0, nullptr)) {
            CATALOG_INFO info{}; info.cbStruct = sizeof info;
            if (CryptCATCatalogInfoFromContext(ci, &info, 0)) {
                std::wstring tag;
                for (DWORD i = 0; i < n; i++) { wchar_t t[3]; swprintf_s(t, L"%02X", hash[i]); tag += t; }
                WINTRUST_CATALOG_INFO wc{}; wc.cbStruct = sizeof wc;
                wc.pcwszCatalogFilePath = info.wszCatalogFile; wc.pcwszMemberFilePath = lp.c_str(); wc.pcwszMemberTag = tag.c_str();
                wc.hMemberFile = f.h; wc.pbCalculatedFileHash = hash; wc.cbCalculatedFileHash = n; wc.hCatAdmin = ca;
                WINTRUST_DATA w2{};
                w2.dwUnionChoice = WTD_CHOICE_CATALOG; w2.pCatalog = &wc;
                ok = verify(w2, publisher);
            }
            CryptCATAdminReleaseCatalogContext(ca, ci, 0);
        }
    }
    CryptCATAdminReleaseContext(ca, 0);
    return ok;
}

// ---------- local checks ----------
std::string sha256Of(const void* d, size_t n) { Sha256 s; s.add(d, n); return s.hex(); }
// The EICAR antivirus test file. Only its hash is stored: the text itself would get this program flagged.
bool isBuiltInBad(const std::string& sha) { return sha == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"; }

static bool in(const std::wstring& e, std::initializer_list<const wchar_t*> l) {
    for (auto x : l) if (e == x) return true;
    return false;
}
static bool harmlessLooking(const std::wstring& e) {
    return in(e, {L".pdf", L".jpg", L".jpeg", L".png", L".gif", L".bmp", L".txt", L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".mp3", L".mp4", L".avi", L".mkv", L".wav", L".csv", L".rtf"});
}
static std::vector<std::wstring> riskyPlaces() {
    std::vector<std::wstring> r;
    for (auto id : {&FOLDERID_Downloads, &FOLDERID_Startup, &FOLDERID_CommonStartup, &FOLDERID_RoamingAppData, &FOLDERID_LocalAppData, &FOLDERID_Desktop}) {
        PWSTR p = nullptr;
        if (SUCCEEDED(SHGetKnownFolderPath(*id, KF_FLAG_DONT_VERIFY, nullptr, &p))) r.push_back(lower(p) + L"\\");
        CoTaskMemFree(p);
    }
    wchar_t t[MAX_PATH + 1];
    if (GetTempPathW(MAX_PATH, t)) { wchar_t l[MAX_PATH + 1]; r.push_back(lower(GetLongPathNameW(t, l, MAX_PATH) ? l : t)); }
    return r;
}

FileFacts examine(const std::wstring& path, const std::set<std::string>& bad) {
    FileFacts r;
    Handle f(CreateFileW(longPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    static thread_local std::vector<unsigned char> b(1 << 20);
    DWORD n = 0;
    if (!f.ok() || !ReadFile(f.h, b.data(), 4096, &n, nullptr)) {
        DWORD e = GetLastError();
        r.blockedByDefender = e == ERROR_VIRUS_INFECTED || e == ERROR_VIRUS_DELETED;
        return r;
    }
    r.readable = true;
    std::wstring ext = extension(path);
    bool mz = false;
    if (n >= 64 && b[0] == 'M' && b[1] == 'Z') {
        DWORD off; memcpy(&off, &b[60], 4);
        mz = off > n - 4 ? off < (64u << 20) : !memcmp(&b[off], "PE\0\0", 4);
    }
    bool script = in(ext, {L".ps1", L".vbs", L".vbe", L".jse", L".wsf", L".hta", L".bat", L".cmd"});
    bool pack = in(ext, {L".zip", L".rar", L".7z", L".iso", L".img", L".msi", L".jar", L".js", L".lnk", L".docm", L".xlsm", L".cab"});
    r.program = mz;
    LARGE_INTEGER size{}; GetFileSizeEx(f.h, &size);
    bool tiny = size.QuadPart <= 4096;
    if (!mz && !script && !pack && !tiny && bad.empty()) return r;      // plain data: header check is enough
    if (size.QuadPart > (1LL << 30)) return r;                           // VirusTotal and friends rarely hold these

    Sha256 sha;
    unsigned long long hist[256]{}, len = 0;
    do {
        sha.add(b.data(), n);
        for (DWORD i = 0; i < n; i++) hist[b[i]]++;
        len += n;
        if (!ReadFile(f.h, b.data(), (DWORD)b.size(), &n, nullptr)) { r.readable = false; return r; }
    } while (n);
    f.close();
    r.sha = sha.hex();

    if (isBuiltInBad(r.sha)) { r.threat = L"EICAR test file"; r.detail = L"Harmless file for testing antivirus programs"; r.malicious = true; return r; }
    if (bad.count(r.sha)) { r.threat = L"Listed in hashes.txt"; r.detail = L"Matches your own list of known bad files"; r.malicious = true; return r; }
    if (!mz && !script && !pack) return r;

    if (mz || ext == L".msi") r.trusted = hasValidSignature(path, &r.publisher) && isWellKnownPublisher(r.publisher);
    std::wstring name = lower(fileName(path)), stem = name.substr(0, name.size() - ext.size());
    bool runs = script || in(ext, {L".exe", L".scr", L".com", L".pif", L".lnk", L".js"});
    if (mz && harmlessLooking(ext)) {
        r.threat = L"Program disguised as " + ext; r.detail = L"The name says document or media, but the contents are a Windows program";
    } else if (runs && r.publisher.empty() && ext != L".lnk" && harmlessLooking(extension(stem))) {
        r.threat = L"Misleading double extension"; r.detail = L"The name makes a program look like a document";
    }
    if (r.trusted) return r;

    static const std::vector<std::wstring> risky = riskyPlaces();
    std::wstring lp = lower(path);
    bool place = std::any_of(risky.begin(), risky.end(), [&](auto& p) { return lp.rfind(p, 0) == 0; });
    double ent = 0;
    for (auto h : hist) if (h) { double p = (double)h / len; ent -= p * std::log2(p); }
    if (mz && !r.publisher.empty()) r.risk = 1;      // signed, but by a name we don't know
    else if (mz) r.risk = 2 + (ent > 7.2 ? 2 : 0);
    else if ((script || pack) && place) r.risk = 1;
    if (r.risk && place) r.risk += 2;
    if (!r.threat.empty()) r.risk += 10;
    return r;
}

// ---------- where to look ----------
static std::wstring known(REFKNOWNFOLDERID id) {
    PWSTR p = nullptr; std::wstring r;
    if (SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, nullptr, &p))) r = p;
    CoTaskMemFree(p);
    return r;
}
static void runKey(HKEY root, const wchar_t* sub, REGSAM view, std::vector<ScanRoot>& out) {
    HKEY k;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | view, &k)) return;
    for (DWORD i = 0;; i++) {
        wchar_t nm[512], v[4096], x[4096]; DWORD nn = 512, vn = sizeof v - 2, ty = 0;
        LSTATUS s = RegEnumValueW(k, i, nm, &nn, nullptr, &ty, (BYTE*)v, &vn);
        if (s == ERROR_NO_MORE_ITEMS) break;
        if (s || (ty != REG_SZ && ty != REG_EXPAND_SZ)) continue;
        v[vn / 2] = 0;
        ExpandEnvironmentStringsW(v, x, 4096);
        std::wstring c = x;
        if (!c.empty() && c[0] == L'"') { c = c.substr(1); c = c.substr(0, c.find(L'"')); }
        else { size_t e = lower(c).find(L".exe"); if (e != c.npos) c.resize(e + 4); }
        if (c.size() > 3 && c[1] == L':' && exists(c)) out.push_back({c, 0, true});
    }
    RegCloseKey(k);
}
std::vector<ScanRoot> quickRoots() {
    std::vector<ScanRoot> r;
    r.push_back({known(FOLDERID_Startup)}); r.push_back({known(FOLDERID_CommonStartup)});
    r.push_back({known(FOLDERID_Downloads)}); r.push_back({known(FOLDERID_Desktop), 1});
    wchar_t t[MAX_PATH + 1], l[MAX_PATH + 1];
    if (GetTempPathW(MAX_PATH, t)) { std::wstring p = GetLongPathNameW(t, l, MAX_PATH) ? l : t; if (p.back() == L'\\') p.pop_back(); r.push_back({p, 2}); }
    const wchar_t* run = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    runKey(HKEY_CURRENT_USER, run, 0, r);
    runKey(HKEY_LOCAL_MACHINE, run, KEY_WOW64_64KEY, r);
    runKey(HKEY_LOCAL_MACHINE, run, KEY_WOW64_32KEY, r);
    Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W pe{}; pe.dwSize = sizeof pe;
    if (snap.ok() && Process32FirstW(snap.h, &pe)) do {
        Handle p(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID));
        wchar_t b[4096]; DWORD n = 4096;
        if (p.ok() && QueryFullProcessImageNameW(p.h, 0, b, &n)) r.push_back({b, 0, true});
    } while (Process32NextW(snap.h, &pe));
    std::erase_if(r, [](auto& x) { return x.path.empty(); });
    return r;
}
std::vector<ScanRoot> fullRoots() {
    std::vector<ScanRoot> r;
    DWORD d = GetLogicalDrives();
    for (int i = 0; i < 26; i++) {
        wchar_t p[] = {(wchar_t)(L'A' + i), L':', L'\\', 0};
        if ((d >> i & 1) && GetDriveTypeW(p) == DRIVE_FIXED) { p[2] = 0; r.push_back({p}); }
    }
    return r;
}

std::vector<HistoryEntry> loadHistory(const std::wstring& dir) {
    std::vector<HistoryEntry> r;
    for (auto& l : split(readText(dir + L"\\history.tsv"), '\n')) {
        auto v = split(l, '\t');
        if (v.size() >= 4) r.push_back({wide(v[0]), wide(v[1]), (size_t)atoll(v[2].c_str()), (size_t)atoll(v[3].c_str())});
    }
    return r;
}

// ---------- the scan ----------
Snapshot Scanner::snapshot() {
    std::lock_guard l(m_);
    Snapshot s = s_;
    if (running_) s.seconds = (GetTickCount64() - t0_) / 1000.0;
    s.threats = det_.size();
    return s;
}
std::vector<Detection> Scanner::detections() { std::lock_guard l(m_); return det_; }
void Scanner::setStatus(const std::wstring& p, const std::wstring& st) {
    std::lock_guard l(m_);
    for (auto& d : det_) if (d.path == p) d.status = st;
}
void Scanner::setTrusted(const std::wstring& p, const std::string& sha, bool on) {
    std::lock_guard l(m_);
    for (auto& d : det_) if ((!p.empty() && d.path == p) || (!sha.empty() && d.sha == sha)) {
        if (on && d.status.empty()) d.status = L"Trusted";
        else if (!on && d.status == L"Trusted") d.status.clear();
    }
}
void Scanner::note(const std::wstring& s) { std::lock_guard l(m_); s_.notes.push_back(s); }
void Scanner::add(Detection d) {
    std::lock_guard l(m_);
    bool listed = std::any_of(det_.begin(), det_.end(), [&](auto& x) { return !_wcsicmp(x.path.c_str(), d.path.c_str()); });
    if (!listed && trust_.hides(d.sha, d.malicious)) { hidden_.insert(lower(d.path)); s_.trusted = hidden_.size(); return; }
    if (hidden_.erase(lower(d.path))) s_.trusted = hidden_.size();
    for (auto& x : det_) if (!_wcsicmp(x.path.c_str(), d.path.c_str())) {
        // Several engines agree: keep the strongest verdict and list every source.
        if (x.source.find(d.source) == x.source.npos) x.source += L" + " + d.source;
        if (d.malicious && !x.malicious) { x.malicious = true; x.threat = d.threat; x.detail = d.detail; }
        if (x.sha.empty()) x.sha = d.sha;
        return;
    }
    det_.push_back(std::move(d));
}
void Scanner::start(std::wstring kind, std::vector<ScanRoot> roots, Config cfg) {
    if (running_) return;
    if (th_.joinable()) th_.join();
    cancel_ = skip_ = false;
    { std::lock_guard l(m_); s_ = {}; s_.stage = Stage::Listing; det_.clear(); cand_.clear(); hidden_.clear(); trust_.load(cfg.dataDir); }
    t0_ = GetTickCount64();
    running_ = true;
    th_ = std::thread([this, kind, roots = std::move(roots), cfg] { run(kind, roots, cfg); });
}

void Scanner::run(std::wstring kind, std::vector<ScanRoot> roots, Config cfg) {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    // 1. List files. Links are not followed, and cloud-only files are not downloaded.
    std::vector<std::wstring> files;
    std::set<std::wstring> seen, active;
    for (auto& r : roots) if (r.active) active.insert(lower(r.path));
    std::wstring own = lower(cfg.dataDir);
    size_t unreadable = 0;
    auto addFile = [&](const std::wstring& p) {
        files.push_back(p);
        if (files.size() % 64 == 0) { std::lock_guard l(m_); s_.total = files.size(); s_.current = p; }
    };
    for (auto& root : roots) {
        DWORD at = GetFileAttributesW(longPath(root.path + (root.path.size() == 2 ? L"\\" : L"")).c_str());
        if (at == INVALID_FILE_ATTRIBUTES) continue;
        if (!(at & FILE_ATTRIBUTE_DIRECTORY)) { if (seen.insert(lower(root.path)).second) addFile(root.path); continue; }
        std::vector<std::pair<std::wstring, int>> stack{{root.path, root.depth}};
        while (!stack.empty() && !cancel_) {
            auto [dir, depth] = stack.back(); stack.pop_back();
            if (!dir.empty() && dir.back() == L'\\') dir.pop_back();
            if (lower(dir) == own) continue;
            WIN32_FIND_DATAW fd;
            HANDLE h = FindFirstFileExW(longPath(dir + L"\\*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (h == INVALID_HANDLE_VALUE) { unreadable++; continue; }
            do {
                std::wstring n = fd.cFileName;
                if (n == L"." || n == L"..") continue;
                DWORD a = fd.dwFileAttributes;
                bool cloud = a & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN);
                bool link = (a & FILE_ATTRIBUTE_REPARSE_POINT) && (fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK || fd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT);
                if (link || cloud) continue;
                std::wstring p = dir + L"\\" + n;
                if (a & FILE_ATTRIBUTE_DIRECTORY) { if (depth > 0) stack.push_back({p, depth - 1}); }
                else if (roots.size() == 1 || seen.insert(lower(p)).second) addFile(p);
            } while (FindNextFileW(h, &fd) && !cancel_);
            FindClose(h);
        }
        if (cancel_) break;
    }
    seen.clear();

    // 2. Local checks, a few files at a time.
    std::set<std::string> bad;
    for (auto& l : split(readText(cfg.dataDir + L"\\hashes.txt"), '\n')) {
        std::string h;
        for (char c : l) { if (!isxdigit((unsigned char)c)) break; h += (char)tolower(c); }
        if (h.size() == 64) bad.insert(h);
    }
    { std::lock_guard l(m_); s_.stage = Stage::Local; s_.total = s_.stageTotal = files.size(); s_.unreadable = unreadable; }
    std::atomic<size_t> next{0};
    std::vector<std::string> shas(files.size());
    auto work = [&] {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        for (size_t i; !cancel_ && (i = next++) < files.size();) {
            { std::lock_guard l(m_); s_.current = files[i]; }
            FileFacts f = examine(files[i], bad);
            // Online lookups are limited, so programs that are running or start with Windows go first.
            if (f.risk > 0 && active.count(lower(files[i]))) f.risk += 5;
            if (f.blockedByDefender) add({files[i], L"Blocked by Windows Security", L"Windows Security", L"Windows refused access because it considers this file malware", "", true, L""});
            if (!f.threat.empty()) add({files[i], f.threat, L"Built-in", f.detail, f.sha, f.malicious, L""});
            shas[i] = f.sha;
            std::lock_guard l(m_);
            s_.done++; s_.stageDone++;
            if (!f.readable && !f.blockedByDefender) s_.unreadable++;
            if (f.risk > 0 && !f.sha.empty() && !f.malicious) {
                auto& c = cand_[f.sha];
                c.sha = f.sha; c.risk = std::max(c.risk, f.risk); c.paths.push_back(files[i]);
            }
        }
    };
    unsigned nt = std::clamp(std::thread::hardware_concurrency() / 2, 1u, 4u);
    std::vector<std::thread> pool;
    for (unsigned i = 0; i < nt; i++) pool.emplace_back(work);
    for (auto& t : pool) t.join();

    // 3. ClamAV
    if (!cancel_ && cfg.clamReady() && !files.empty()) clam(cfg, files, shas, active);

    // 4. Online lookups
    { std::lock_guard l(m_); s_.candidates = cand_.size(); }
    if (!cancel_ && cfg.online && (!cfg.vtKey.empty() || !cfg.mbKey.empty()) && !cand_.empty()) online(cfg);

    std::string line;
    {
        std::lock_guard l(m_);
        s_.seconds = (GetTickCount64() - t0_) / 1000.0;
        s_.cancelled = cancel_;
        s_.stage = Stage::Done;
        std::stable_sort(det_.begin(), det_.end(), [](auto& a, auto& b) { return a.malicious > b.malicious; });
        line = utf8(timeStamp() + L"\t" + kind) + "\t" + std::to_string(s_.done) + "\t" + std::to_string(det_.size()) + "\n";
    }
    if (!cancel_) writeText(cfg.dataDir + L"\\history.tsv", line, true);
    running_ = false;
}

// Files already checked with the current signatures are remembered by content (SHA-256), so repeat
// scans are quick and a stopped scan continues where it left off.
void Scanner::clam(const Config& cfg, const std::vector<std::wstring>& files, const std::vector<std::string>& shas, const std::set<std::wstring>& active) {
    { std::lock_guard l(m_); s_.stage = Stage::Clam; s_.stageDone = 0; s_.stageTotal = files.size(); s_.current = L"Loading the ClamAV signatures"; }
    std::string stamp = "clam1";
    for (auto n : {L"main.cvd", L"main.cld", L"daily.cvd", L"daily.cld"}) {
        WIN32_FILE_ATTRIBUTE_DATA a{};
        GetFileAttributesExW((cfg.clamDb.dir + L"\\" + n).c_str(), GetFileExInfoStandard, &a);
        stamp += "-" + std::to_string(a.nFileSizeLow) + "." + std::to_string(a.ftLastWriteTime.dwHighDateTime) + "." + std::to_string(a.ftLastWriteTime.dwLowDateTime);
    }
    std::wstring memo = cfg.dataDir + L"\\clam-cache.txt";
    std::map<std::string, bool> known;       // sha -> only partly checked
    auto old = split(readText(memo), '\n');
    if (old[0] == stamp) { for (auto& l : old) if (l.size() == 66) known[l.substr(0, 64)] = l[65] == 'P'; }
    else writeText(memo, stamp + "\n");

    struct Job { size_t i; bool first; unsigned long long size; };
    std::vector<Job> jobs;
    std::map<std::wstring, std::string> shaOf;
    size_t partial = 0;
    for (size_t i = 0; i < files.size(); i++) {
        auto k = shas[i].empty() ? known.end() : known.find(shas[i]);
        if (k != known.end()) { partial += k->second; continue; }
        WIN32_FILE_ATTRIBUTE_DATA a{};
        GetFileAttributesExW(longPath(files[i]).c_str(), GetFileExInfoStandard, &a);
        jobs.push_back({i, active.count(lower(files[i])) != 0, (unsigned long long)a.nFileSizeHigh << 32 | a.nFileSizeLow});
        if (!shas[i].empty()) shaOf[lower(files[i])] = shas[i];
    }
    { std::lock_guard l(m_); s_.clamRemembered = files.size() - jobs.size(); s_.stageDone = s_.clamRemembered; s_.clamPartial = partial; s_.clamUsed = jobs.empty(); }
    if (jobs.empty()) return;
    // Running and startup programs first, then small files before big archives.
    std::sort(jobs.begin(), jobs.end(), [](auto& a, auto& b) { return a.first != b.first ? a.first : a.size < b.size; });

    // Each process holds about 1 GB of signatures: use what is free and leave 3 GB spare.
    MEMORYSTATUSEX ms{}; ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms);
    int room = (int)((ms.ullAvailPhys >> 20) / 1200) - 2;
    int n = std::clamp(std::min({room, (int)std::thread::hardware_concurrency() / 4, (int)(jobs.size() / 20) + 1}), 1, 4);
    std::vector<std::vector<std::wstring>> part(n);
    for (size_t j = 0; j < jobs.size(); j++) part[j % n].push_back(files[jobs[j].i]);
    std::vector<std::thread> pool;
    std::vector<ClamResult> res(n);
    for (int k = 0; k < n; k++) pool.emplace_back([&, k] {
        res[k] = runClam(cfg.clamPath, cfg.clamDb.dir, cfg.dataDir + L"\\clam-work-" + std::to_wstring(k), part[k], cancel_, [&](const std::wstring& p, const std::string& t, ClamHit hit) {
            if (hit == ClamHit::Found) {
                auto k = shaOf.find(lower(p));
                add({p, wide(oneLine(t)), L"ClamAV", L"Matches a ClamAV signature", k != shaOf.end() ? k->second : trust_.empty() ? "" : hashFile(p), true, L""});
            }
            std::lock_guard l(m_);
            s_.stageDone++; s_.current = p;
            if (hit == ClamHit::Partial || hit == ClamHit::TimedOut) s_.clamPartial++;
            if (hit == ClamHit::Error) s_.clamErrors++;
            auto s = shaOf.find(lower(p));
            if (s != shaOf.end() && (hit == ClamHit::Ok || hit == ClamHit::Partial)) writeText(memo, s->second + (hit == ClamHit::Ok ? " K\n" : " P\n"), true);
        });
    });
    for (auto& t : pool) t.join();
    bool all = true;
    for (auto& r : res) {
        all = all && r.ran;
        if (!r.problem.empty()) note(r.problem + L", so some files were not checked by it");
    }
    std::lock_guard l(m_);
    s_.clamUsed = all;
}

void Scanner::online(const Config& cfg) {
    std::vector<Candidate> c;
    for (auto& [k, v] : cand_) c.push_back(v);
    std::stable_sort(c.begin(), c.end(), [](auto& a, auto& b) { return a.risk > b.risk; });
    LookupCache cache;
    cache.load(cfg.dataDir + L"\\cache.tsv");
    { std::lock_guard l(m_); s_.stage = Stage::Online; s_.stageDone = 0; s_.stageTotal = c.size(); }
    static std::deque<ULONGLONG> sent;      // VirusTotal request times, kept between scans
    bool mb = !cfg.mbKey.empty(), vt = !cfg.vtKey.empty();
    int vtLeft = cfg.vtPerScan, mbLeft = 300;

    auto apply = [&](const Candidate& x, const Lookup& l, const wchar_t* src) {
        if (l.verdict != Verdict::Malicious && l.verdict != Verdict::Suspicious) return;
        for (auto& p : x.paths) add({p, wide(l.name), src, wide(l.detail), x.sha, l.verdict == Verdict::Malicious, L""});
    };
    for (auto& x : c) {
        if (cancel_ || skip_) break;
        { std::lock_guard l(m_); s_.current = x.paths[0]; }
        bool answered = false, known = false;
        Lookup l;
        if (!cfg.mbKey.empty()) {
            bool got = cache.get("mb", x.sha, l);
            if (!got && mb && mbLeft-- > 0) {
                l = askMalwareBazaar(cfg.mbKey, x.sha);
                cache.put("mb", x.sha, l);
                got = l.verdict != Verdict::Error;
                if (l.stop) { mb = false; note(wide(l.detail)); }
            }
            if (got) { answered = true; known = l.verdict == Verdict::Malicious; apply(x, l, L"MalwareBazaar"); }
        }
        if (!cfg.vtKey.empty() && !known) {
            bool got = cache.get("vt", x.sha, l);
            if (!got && vt && vtLeft > 0) {
                for (;;) {      // free keys: 4 requests in any 60 seconds
                    ULONGLONG now = GetTickCount64();
                    while (!sent.empty() && now - sent.front() > 61000) sent.pop_front();
                    if (sent.size() < 4 || cancel_ || skip_) break;
                    { std::lock_guard g(m_); s_.waitSeconds = (int)((61000 - (now - sent.front())) / 1000) + 1; }
                    Sleep(100);
                }
                { std::lock_guard g(m_); s_.waitSeconds = 0; }
                if (cancel_ || skip_) break;
                sent.push_back(GetTickCount64());
                vtLeft--;
                l = askVirusTotal(cfg.vtKey, x.sha);
                cache.put("vt", x.sha, l);
                got = l.verdict != Verdict::Error;
                if (l.stop) { vt = false; note(wide(l.detail)); }
            }
            if (got) { answered = true; apply(x, l, L"VirusTotal"); }
        }
        std::lock_guard g(m_);
        s_.stageDone++;
        if (answered) s_.onlineChecked++;
        if (!mb && !vt) break;
    }
}
