// Vigil Hawk: PS2-inspired interface for the scan engine.
#include "gfx.h"
#include "quarantine.h"
#include "scanner.h"
#include "signatures.h"
#include "sound.h"
#include <shellapi.h>
#include <shlobj.h>
#include <windowsx.h>
#include <xinput.h>
#include <algorithm>
#include <cmath>
#include <functional>
using namespace DirectX;

enum class Screen { Boot, Menu, Scan, Results, Quarantine, Settings, Trusted, Update };
enum Btn { Cross, Circle, Triangle, Square, Up, Down, Left, Right };
typedef D2D1_COLOR_F Col;
static Col rgba(float r, float g, float b, float a = 1) { return {r, g, b, a}; }
static float rnd(int i) { float f = std::sin(i * 127.1f + 3.7f) * 43758.547f; return f - std::floor(f); }
static float ease(float t) { t = std::clamp(t, 0.f, 1.f); return t * t * (3 - 2 * t); }
static std::wstring num(size_t n) {
    std::wstring s = std::to_wstring(n);
    for (int i = (int)s.size() - 3; i > 0; i -= 3) s.insert(i, L",");
    return s;
}
static std::wstring duration(double s) { wchar_t b[32]; int t = (int)s; if (t >= 3600) swprintf_s(b, L"%d:%02d:%02d", t / 3600, t / 60 % 60, t % 60); else swprintf_s(b, L"%d:%02d", t / 60, t % 60); return b; }
static std::wstring bytes(unsigned long long n) { wchar_t b[32]; if (n < 1024) swprintf_s(b, L"%llu bytes", n); else if (n < 1048576) swprintf_s(b, L"%.1f KB", n / 1024.0); else swprintf_s(b, L"%.1f MB", n / 1048576.0); return b; }

class App {
public:
    HWND hwnd = nullptr;
    Gfx g;
    Config cfg;
    bool focused = true;

    void init(const std::wstring& data) {
        cfg.load(data);
        trust_.load(data);
        history_ = loadHistory(data);
        if (cfg.sound) playSound(Sfx::Boot);
        QueryPerformanceFrequency(&freq_); QueryPerformanceCounter(&t0_);
    }
    bool busy() const { return scanner_.running() || upd_.running(); }
    void reloadConfig() { cfg.load(cfg.dataDir); }
    void drop(std::vector<ScanRoot> r) { if (!busy() && !modal_.on && !r.empty()) begin(L"Dropped files", std::move(r)); }

    // ---------- input ----------
    void press(Btn b) {
        if (screen_ == Screen::Boot) { go(Screen::Menu); return; }
        if (next_ != screen_) return;
        if (modal_.on) {
            int n = (int)modal_.opts.size();
            if (n && (b == Up || b == Down)) move(modal_.sel, b == Up ? -1 : 1, n);
            if (b == Cross) { modal_.on = false; sfx(Sfx::Accept); auto f = n ? modal_.opts[modal_.sel].run : modal_.yes; f(); }     // a copy: f may open another box
            if (b == Circle) { modal_.on = false; sfx(Sfx::Back); }
            return;
        }
        int d = b == Up ? -1 : b == Down ? 1 : 0;
        switch (screen_) {
        case Screen::Menu:
            if (d) move(menuSel_, d, (int)menu().size());
            if (b == Cross) { sfx(Sfx::Accept); auto m = menu(); m[menuSel_].run(); }
            break;
        case Screen::Scan:
            if (b == Circle) { sfx(Sfx::Back); scanner_.cancel(); }
            if (b == Square && snap_.stage == Stage::Online) { sfx(Sfx::Accept); scanner_.skipOnline(); }
            break;
        case Screen::Update:
            if (upd_.running()) { if (b == Circle) { sfx(Sfx::Back); upd_.cancel(); } }
            else if (b == Cross || b == Circle) { sfx(b == Cross ? Sfx::Accept : Sfx::Back); go(Screen::Menu); }
            break;
        case Screen::Results: {
            if (b == Circle) { sfx(Sfx::Back); go(Screen::Menu); break; }
            if (det_.empty()) { if (b == Cross) { sfx(Sfx::Accept); go(Screen::Menu); } break; }
            if (d) move(resSel_, d, (int)det_.size());
            auto& x = det_[resSel_];
            if (b == Cross && x.status.empty()) { sfx(Sfx::Accept); quarantine({x}); }
            if (b == Triangle) options(x);
            if (b == Square) {
                std::vector<Detection> v;
                for (auto& y : det_) if (y.malicious && y.status.empty()) v.push_back(y);
                if (!v.empty()) { sfx(Sfx::Accept); quarantine(v); }
            }
            break;
        }
        case Screen::Quarantine: {
            if (b == Circle) { sfx(Sfx::Back); go(Screen::Menu); break; }
            if (items_.empty()) break;
            int s = b == Left ? -1 : b == Right ? 1 : b == Up ? -COLS : b == Down ? COLS : 0;
            if (s && qSel_ + s >= 0 && qSel_ + s < (int)items_.size()) { qSel_ += s; sfx(Sfx::Move); }
            auto q = items_[qSel_];
            if (b == Cross) ask(L"Restore this file?", L"\"" + fileName(q.path) + L"\" will go back to its original folder and could run again. Only do this if you're sure it is safe.", L"Restore", [=, this] { result(quar().restore(q), L"File restored"); });
            if (b == Square) ask(L"Delete permanently?", L"\"" + fileName(q.path) + L"\" will be erased from quarantine. This can't be undone.", L"Delete", [=, this] { result(quar().remove(q), L"File deleted"); });
            break;
        }
        case Screen::Trusted: {
            if (b == Circle) { sfx(Sfx::Back); go(Screen::Settings); break; }
            auto v = trust_.list();
            if (v.empty()) break;
            if (d) move(trustSel_, d, (int)v.size());
            auto x = v[trustSel_];
            if (b == Cross) { sfx(Sfx::Accept); untrust(x.sha); }
            if (b == Triangle) { sfx(Sfx::Accept); reveal(x.path); }
            break;
        }
        case Screen::Settings: {
            if (b == Circle) { sfx(Sfx::Back); go(Screen::Menu); break; }
            auto r = settings();
            if (d) move(setSel_, d, (int)r.size());
            if (b == Left || b == Right || b == Cross) r[setSel_].change(b == Left ? -1 : 1);
            break;
        }
        default: break;
        }
    }
    void mouse(float x, float y, bool click, int wheel) {
        if (wheel) { press(wheel > 0 ? Up : Down); return; }
        if (click && screen_ == Screen::Boot) { press(Cross); return; }
        for (int i = (int)hits_.size() - 1; i >= 0; i--) {
            auto h = hits_[i];
            if (x < h.x || y < h.y || x > h.x + h.w || y > h.y + h.h) continue;
            if (modal_.on && !h.modal) continue;
            if (h.sel && *h.sel != h.index) { *h.sel = h.index; if (!click) sfx(Sfx::Move); }
            if (click && h.btn >= 0) press((Btn)h.btn);
            return;
        }
    }

    // ---------- frame ----------
    void frame() {
        LARGE_INTEGER n; QueryPerformanceCounter(&n);
        float t = (float)((n.QuadPart - t0_.QuadPart) / (double)freq_.QuadPart);
        dt_ = std::min(.1f, t - now_); now_ = t;
        snap_ = scanner_.snapshot();
        if (screen_ == Screen::Boot && now_ > 5.2f) go(Screen::Menu);
        if (screen_ == Screen::Scan && next_ == screen_ && !scanner_.running() && snap_.stage == Stage::Done) {
            det_ = scanner_.detections(); resSel_ = 0;
            history_ = loadHistory(cfg.dataDir);
            sfx(det_.empty() ? Sfx::Done : Sfx::Alert);
            go(Screen::Results);
        }
        if (updating_ && !upd_.running()) { updating_ = false; reloadConfig(); auto u = upd_.state(); if (!u.cancelled) sfx(u.ok ? Sfx::Done : Sfx::Alert); }
        if (next_ != screen_) { fade_ -= dt_ * 5; if (fade_ <= 0) { fade_ = 0; screen_ = next_; since_ = now_; } }
        else fade_ = std::min(1.f, fade_ + dt_ * 3.5f);

        bool danger = (screen_ == Screen::Results && !det_.empty()) || (screen_ == Screen::Scan && snap_.threats);
        red_ += ((danger ? 1.f : 0.f) - red_) * std::min(1.f, dt_ * 3);

        Scene s;
        s.time = now_; s.scanlines = cfg.scanlines; s.rayTracing = cfg.rayTracing;
        s.fog = {.008f + .11f * red_, .018f - .008f * red_, .075f - .055f * red_};
        s.brightness = screen_ == Screen::Boot ? ease(now_ / 1.2f) * fade_ : fade_;
        switch (screen_) {
        case Screen::Boot: case Screen::Menu: towers(s); break;
        case Screen::Quarantine: icons(s); break;
        default: ring(s);
        }
        g.begin(s);
        hits_.clear();
        a_ = fade_;
        switch (screen_) {
        case Screen::Boot: drawBoot(); break;
        case Screen::Menu: drawMenu(); break;
        case Screen::Scan: drawScan(); break;
        case Screen::Results: drawResults(); break;
        case Screen::Quarantine: drawQuarantine(); break;
        case Screen::Settings: drawSettings(); break;
        case Screen::Trusted: drawTrusted(); break;
        case Screen::Update: drawUpdate(); break;
        }
        a_ = 1;
        if (now_ < toastEnd_) {
            float k = std::min(1.f, (toastEnd_ - now_) * 2), W = g.width();
            g.rect(W / 2 - 420, 604, 840, 40, rgba(.02f, .03f, .08f, .88f * k));
            g.text(toast_, W / 2, 613, 18, toastBad_ ? rgba(1, .6f, .55f, k) : rgba(.7f, 1, .85f, k), Align::Center, 810);
        }
        if (modal_.on) drawModal();
        g.end(focused || busy() ? 1 : 3);
    }

private:
    struct Item { std::wstring name, hint; std::function<void()> run; };
    struct Setting { std::wstring name, value, hint; bool good; std::function<void(int)> change; };
    struct Hit { float x, y, w, h; int* sel; int index, btn; bool modal; };
    struct Modal { bool on = false; std::wstring title, body, ok; std::function<void()> yes; std::vector<Item> opts; int sel = 0; } modal_;
    static const int COLS = 5;

    Scanner scanner_;
    Updater upd_;
    bool updating_ = false;
    TrustList trust_;
    Snapshot snap_;
    std::vector<Detection> det_;
    std::vector<HistoryEntry> history_;
    std::vector<QuarantineItem> items_;
    std::vector<Hit> hits_;
    Screen screen_ = Screen::Boot, next_ = Screen::Boot;
    LARGE_INTEGER freq_{}, t0_{};
    float now_ = 0, dt_ = 0, fade_ = 1, since_ = 0, red_ = 0, a_ = 1, toastEnd_ = 0;
    std::wstring toast_; bool toastBad_ = false;
    int menuSel_ = 0, resSel_ = 0, qSel_ = 0, setSel_ = 0, trustSel_ = 0;

    Quarantine quar() const { return Quarantine(cfg.dataDir + L"\\quarantine"); }
    void sfx(Sfx s) { if (cfg.sound) playSound(s); }
    void go(Screen s) { next_ = s; toastEnd_ = 0; if (s == Screen::Quarantine) { items_ = quar().list(); qSel_ = 0; } if (s == Screen::Trusted) trustSel_ = 0; }
    void move(int& sel, int d, int n) { if (n < 2) return; sel = (sel + d + n) % n; sfx(Sfx::Move); }
    void say(const std::wstring& s, bool bad) { toast_ = s; toastBad_ = bad; toastEnd_ = now_ + 6; }
    void result(const std::wstring& err, const wchar_t* ok) { say(err.empty() ? ok : err, !err.empty()); items_ = quar().list(); qSel_ = std::clamp(qSel_, 0, std::max(0, (int)items_.size() - 1)); }
    void ask(std::wstring t, std::wstring b, std::wstring ok, std::function<void()> f) { modal_ = {true, std::move(t), std::move(b), std::move(ok), std::move(f), {}, 0}; sfx(Sfx::Accept); }
    void begin(const wchar_t* kind, std::vector<ScanRoot> r) { det_.clear(); scanner_.start(kind, std::move(r), cfg); snap_ = scanner_.snapshot(); go(Screen::Scan); }
    void quarantine(const std::vector<Detection>& v) {
        int ok = 0; std::wstring err;
        for (auto& d : v) {
            auto e = quar().add(d.path, d.threat, d.source);
            if (e.empty()) { ok++; scanner_.setStatus(d.path, L"Quarantined"); } else err = fileName(d.path) + L": " + e;
        }
        det_ = scanner_.detections();
        if (!err.empty()) say(err, true); else say(ok == 1 ? L"Moved to quarantine" : std::to_wstring(ok) + L" files moved to quarantine", false);
    }
    // Triangle on a result: the less common actions.
    void options(const Detection& x) {
        std::vector<Item> o{{L"Open folder", L"", [this, p = x.path] { reveal(p); }}};
        if (x.status == L"Trusted") o.push_back({L"Stop trusting this file", L"", [this, x] { untrust(x.sha.empty() ? hashFile(x.path) : x.sha); }});
        if (x.status.empty() && !x.malicious) o.push_back({L"Trust this file", L"", [this, x] { trust({x}); }});
        if (x.status.empty() && x.malicious) o.push_back({L"Trust this file", L"", [this, x] {
            ask(L"Trust a known threat?", L"\"" + fileName(x.path) + L"\" was rated a known threat. Vigil Hawk will stop reporting it, whatever the databases say. Only do this if you're sure it is safe.", L"Trust it", [this, x] { trust({x}); });
        }});
        std::vector<Detection> all;
        for (auto& y : det_) if (!y.malicious && y.status.empty()) all.push_back(y);
        if (all.size() > 1) o.push_back({L"Trust all " + num(all.size()) + L" suspicious files", L"", [this, all] {
            ask(L"Trust all " + num(all.size()) + L" suspicious files?", L"Vigil Hawk will stop listing them unless their contents change or they become known threats. Known threats are not included.", L"Trust all", [this, all] { trust(all); });
        }});
        modal_ = {true, fileName(x.path), L"", L"Select", {}, std::move(o), 0};
        sfx(Sfx::Accept);
    }
    void trust(const std::vector<Detection>& v) {
        std::vector<TrustEntry> e; size_t bad = 0;
        std::vector<std::pair<std::wstring, std::string>> done;
        for (auto& d : v) {
            std::string sha = d.sha.empty() ? hashFile(d.path) : d.sha;
            if (sha.empty()) { bad++; continue; }
            e.push_back({sha, timeStamp(), d.path, d.threat, d.malicious});
            done.push_back({d.path, sha});
        }
        if (e.empty()) { say(L"The file couldn't be read, so it can't be trusted", true); return; }
        trust_.load(cfg.dataDir);
        if (!trust_.add(std::move(e))) { say(L"Couldn't save the trusted list", true); return; }
        for (auto& [p, s] : done) scanner_.setTrusted(p, s, true);
        det_ = scanner_.detections();
        say((done.size() == 1 ? L"File trusted. Undo it here or in System Configuration" : num(done.size()) + L" files trusted. Undo it in System Configuration") + (bad ? L". " + num(bad) + L" couldn't be read" : L""), bad > 0);
    }
    void untrust(const std::string& sha) {
        trust_.load(cfg.dataDir);
        if (!trust_.remove(sha)) { say(L"Couldn't save the trusted list", true); return; }
        scanner_.setTrusted(L"", sha, false);
        det_ = scanner_.detections();
        trustSel_ = std::clamp(trustSel_, 0, std::max(0, (int)trust_.size() - 1));
        say(L"No longer trusted. The next scan can report it again", false);
    }
    std::string clipboard() const {
        std::string s;
        if (!OpenClipboard(hwnd)) return s;
        if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) if (auto p = (const wchar_t*)GlobalLock(h)) { s = utf8(std::wstring(p, wcsnlen(p, std::min<size_t>(1000, GlobalSize(h) / 2)))); GlobalUnlock(h); }
        CloseClipboard();
        return s;
    }
    void reveal(const std::wstring& p) {
        PIDLIST_ABSOLUTE id = nullptr;
        if (SUCCEEDED(SHParseDisplayName(p.c_str(), nullptr, &id, 0, nullptr))) { SHOpenFolderAndSelectItems(id, 0, nullptr, 0); CoTaskMemFree(id); }
        else say(L"The file is no longer there", true);
    }
    void pick(bool folder) {
        ComPtr<IFileOpenDialog> d;
        if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&d)))) return;
        DWORD o = 0; d->GetOptions(&o);
        d->SetOptions(o | FOS_FORCEFILESYSTEM | (folder ? FOS_PICKFOLDERS : FOS_ALLOWMULTISELECT));
        d->SetTitle(folder ? L"Choose a folder to scan" : L"Choose files to scan");
        ComPtr<IShellItemArray> a; DWORD n = 0;
        if (FAILED(d->Show(hwnd)) || FAILED(d->GetResults(&a))) return;
        a->GetCount(&n);
        std::vector<ScanRoot> r;
        for (DWORD i = 0; i < n; i++) {
            ComPtr<IShellItem> it; PWSTR p = nullptr;
            if (SUCCEEDED(a->GetItemAt(i, &it)) && SUCCEEDED(it->GetDisplayName(SIGDN_FILESYSPATH, &p))) r.push_back({p});
            CoTaskMemFree(p);
        }
        if (!r.empty()) begin(folder ? L"Folder scan" : L"File scan", std::move(r));
    }
    std::vector<Item> menu() {
        std::vector<Item> m = {
            {L"Quick Scan", L"Downloads, desktop, startup items and running programs", [this] { begin(L"Quick scan", quickRoots()); }},
            {L"Scan Folder", L"Choose one folder. You can also drop files onto this window", [this] { pick(true); }},
            {L"Scan File", L"Choose one or more files", [this] { pick(false); }},
            {L"Full Scan", L"Every file on every internal drive. This can take hours", [this] { begin(L"Full scan", fullRoots()); }}};
        if (!det_.empty()) m.push_back({L"Last Results", L"Go back to what the last scan found", [this] { go(Screen::Results); }});
        m.push_back({L"Quarantine", L"Files that were locked away. Restore or delete them", [this] { go(Screen::Quarantine); }});
        if (!cfg.clamPath.empty()) m.push_back({L"Update Signatures", cfg.clamDb.version ? L"ClamAV signatures from " + cfg.clamDb.date + L". Get the latest" : L"Download the ClamAV signatures, about 110 MB", [this] { upd_.start(cfg); updating_ = true; go(Screen::Update); }});
        m.push_back({L"System Configuration", L"Databases, keys, sound and display", [this] { go(Screen::Settings); }});
        if (menuSel_ >= (int)m.size()) menuSel_ = 0;
        return m;
    }
    static std::wstring keyHint(bool locked) { return locked ? L"The saved key was encrypted on another PC or Windows account. Select to paste it again" : L"Select to paste your free key, or to get one"; }
    std::vector<Setting> settings() {
        auto flip = [this](bool Config::* f) { return [this, f](int) { cfg.*f = !(cfg.*f); cfg.save(); sfx(Sfx::Accept); }; };
        auto key = [this](const wchar_t* name, const wchar_t* title, const wchar_t* url) { return [=, this](int) {
            std::vector<Item> o{
                {L"Paste key from clipboard", L"", [=, this] { if (cfg.setKey(name, clipboard())) say(L"Key saved, encrypted for this Windows account", false); else say(L"The clipboard doesn't hold a key. Copy it from the website first", true); }},
                {L"Get a free key", L"", [=, this] { ShellExecuteW(hwnd, L"open", url, nullptr, nullptr, SW_SHOW); }},
                {L"Open settings file", L"", [this] { ShellExecuteW(hwnd, L"open", L"notepad.exe", (L"\"" + cfg.iniPath() + L"\"").c_str(), nullptr, SW_SHOW); }}};
            modal_ = {true, title, L"", L"Select", {}, std::move(o), 0};
            sfx(Sfx::Accept);
        }; };
        return {
            {L"Online Lookups", cfg.online ? L"On" : L"Off", L"Checks unknown programs by fingerprint. Files never leave this PC", cfg.online, flip(&Config::online)},
            {L"ClamAV", cfg.clamOld() ? L"Out of date" : cfg.clamReady() ? L"Ready" : cfg.clamPath.empty() ? L"Not installed" : L"No signatures", cfg.clamReady() ? L"Signatures from " + cfg.clamDb.date + L", version " + std::to_wstring(cfg.clamDb.version) + L". Update them from the main menu" : cfg.clamPath.empty() ? L"Free offline signatures. Select to open the ClamAV download page" : L"Choose Update Signatures on the main menu to download them", cfg.clamReady() && !cfg.clamOld(),
                [this](int) { sfx(Sfx::Accept); if (cfg.clamPath.empty()) ShellExecuteW(hwnd, L"open", L"https://www.clamav.net/downloads", nullptr, nullptr, SW_SHOW); else reveal(cfg.clamPath); }},
            {L"VirusTotal", cfg.vtLocked ? L"Paste it again" : cfg.vtKey.empty() ? L"No key" : L"Key set", keyHint(cfg.vtLocked), !cfg.vtKey.empty(), key(L"virustotal", L"VirusTotal key", L"https://www.virustotal.com/gui/join-us")},
            {L"MalwareBazaar", cfg.mbLocked ? L"Paste it again" : cfg.mbKey.empty() ? L"No key" : L"Key set", keyHint(cfg.mbLocked), !cfg.mbKey.empty(), key(L"malwarebazaar", L"MalwareBazaar key", L"https://auth.abuse.ch/")},
            {L"VirusTotal Limit", std::to_wstring(cfg.vtPerScan) + L" per scan", L"The free key allows 4 lookups a minute, so 20 takes about 5 minutes", true,
                [this](int d) { cfg.vtPerScan = std::clamp(cfg.vtPerScan + d * 5, 0, 500); cfg.save(); sfx(Sfx::Move); }},
            {L"Trusted Files", trust_.empty() ? L"None" : num(trust_.size()), L"Files you told Vigil Hawk not to report. Select to see them or undo it", true, [this](int) { sfx(Sfx::Accept); go(Screen::Trusted); }},
            {L"Sound", cfg.sound ? L"On" : L"Off", L"Menu sounds", cfg.sound, flip(&Config::sound)},
            {L"Ray Tracing", !g.canTrace() ? L"Not supported" : cfg.rayTracing ? L"On" : L"Off", g.canTrace() ? L"Traced reflections and shadows. Turn it off if the menus feel slow" : L"Needs a graphics card with Direct3D 11", g.canTrace() && cfg.rayTracing, flip(&Config::rayTracing)},
            {L"Scanlines", cfg.scanlines ? L"On" : L"Off", L"TV-style lines over the background", cfg.scanlines, flip(&Config::scanlines)}};
    }

    // ---------- 3D ----------
    // One tower per past scan, rising with the number of files checked. Red ones found something.
    void towers(Scene& s) {
        float in = ease(now_ / 4.5f), an = now_ * .045f + (1 - in) * 1.6f;
        float R = 15 - (1 - in) * 11, H = 13 + (1 - in) * 26;
        s.eye = XMVectorSet(std::cos(an) * R, H, std::sin(an) * R, 1);
        s.at = XMVectorSet(0, 0, 0, 1);
        s.fov = .85f; s.fogDensity = .055f;
        const int N = 17;
        s.gridSize = N; s.gridCell = 1.75f;
        std::vector<std::pair<float, int>> order;
        for (int i = 0; i < N * N; i++) { float x = i % N - 8.f, z = i / N - 8.f; order.push_back({x * x + z * z + rnd(i) * 9, i}); }
        std::sort(order.begin(), order.end());
        for (int k = 0; k < N * N; k++) {
            int i = order[k].second;
            float x = (i % N - 8) * 1.75f, z = (i / N - 8) * 1.75f, h = .5f + rnd(i) * 1.1f;
            XMFLOAT4 c = {.16f, .24f, .50f, 1};
            if (k < (int)history_.size()) {
                auto& e = history_[history_.size() - 1 - k];
                h += .8f + std::log10(1.f + e.files) * 1.1f;
                c = e.threats ? XMFLOAT4{.75f, .14f, .16f, 1} : XMFLOAT4{.30f, .46f, .85f, 1};
            }
            h *= ease(now_ / 2.5f - rnd(i + 900) * .5f) * .95f + .05f;
            Inst n; XMStoreFloat4x4(&n.w, XMMatrixScaling(1.12f, h, 1.12f) * XMMatrixTranslation(x, h / 2 - 1.5f, z));
            n.color = c; n.prm = {.05f, 1, 0, 0};
            s.solid.push_back(n);
        }
        // Lights run along the gaps between towers
        static const XMFLOAT4 C[] = {{.25f, .75f, 1, 1}, {.35f, .45f, 1, 1}, {.75f, .4f, 1, 1}, {.3f, 1, .75f, 1}};
        for (int i = 0; i < 9; i++) {
            float lane = (std::floor(rnd(i + 50) * 14) - 6.5f) * 1.75f, sp = 2.2f + rnd(i + 60) * 2.4f, y = -.4f + rnd(i + 70) * 1.6f;
            for (int k = 0; k < 14; k++) {
                float p = std::fmod(now_ * sp + rnd(i + 80) * 40 - k * .16f + 400, 40.f) - 20;
                if (i & 1) p = -p;
                auto c = C[i % 4]; c.w = (1 - k / 14.f) * (k ? .4f : 1.2f);
                auto at = i % 3 ? XMVectorSet(lane, y, p, 1) : XMVectorSet(p, y, lane, 1);
                s.orb(at, k ? .55f : 1.0f, c);
                if (!k) s.light(at, 5.5f, c);
            }
        }
    }
    static constexpr float UNIT = 7.2794f / 720;     // world size of one UI unit on the z=0 plane of this camera
    void flat(Scene& s) { s.eye = XMVectorSet(0, 0, -10, 1); s.at = XMVectorZero(); s.fov = XMConvertToRadians(40); s.fogDensity = .02f; }
    XMFLOAT2 at(float x, float y) { return {(x - g.width() / 2) * UNIT, (360 - y) * UNIT}; }
    float progress() const { return snap_.stageTotal ? std::min(1.f, (float)snap_.stageDone / snap_.stageTotal) : 0; }

    // Twelve glass rods. They light up as the current step progresses.
    void ring(Scene& s) {
        flat(s);
        float W = g.width();
        bool upd = screen_ == Screen::Update, scan = screen_ == Screen::Scan || (upd && upd_.running()), clean = (screen_ == Screen::Results && det_.empty()) || (upd && !scan);
        XMFLOAT2 c = upd ? at(W / 2, 268) : scan ? at(W / 2, 262) : clean ? at(W / 2, 235) : at(W * .80f, 330);
        float R = upd ? 1.1f : scan ? 1.45f : clean ? 1.1f : 1.7f, dim = scan || clean ? 1 : screen_ == Screen::Results ? .22f : .55f, sp = scan ? 1 : .35f;
        float lit = upd && !scan && !upd_.state().ok ? 0.f : scan ? progress() * 12 : 12;
        for (int i = 0; i < 12; i++) {
            float a = i * XM_2PI / 12, on = std::clamp(lit - i, 0.f, 1.f);
            if (scan && (upd || snap_.stage == Stage::Listing)) on = std::pow(.5f + .5f * std::cos(a - now_ * 3), 4.f);
            XMMATRIX m = XMMatrixScaling(.24f, .92f, .24f) * XMMatrixRotationY(now_ * sp + i * .5f) * XMMatrixTranslation(0, R, 0) * XMMatrixRotationZ(-a)
                * XMMatrixRotationX(std::sin(now_ * .35f) * .45f) * XMMatrixRotationY(std::sin(now_ * .27f) * .55f) * XMMatrixTranslation(c.x, c.y, 0);
            Inst n; XMStoreFloat4x4(&n.w, m);
            XMFLOAT4 col = {.22f, .36f, .75f, 1};
            if (on > 0) { XMFLOAT4 b = red_ > .5f ? XMFLOAT4{1, .22f, .2f, 1} : clean ? XMFLOAT4{.3f, .95f, .75f, 1} : XMFLOAT4{.4f, .8f, 1, 1}; col = {col.x + (b.x - col.x) * on, col.y + (b.y - col.y) * on, col.z + (b.z - col.z) * on, 1}; }
            col.x *= dim; col.y *= dim; col.z *= dim;
            n.color = col; n.prm = {on * .65f * dim, .28f, 0, 0};
            s.glass.push_back(n);
        }
        for (int i = 0; i < 6; i++) for (int k = 0; k < 10; k++) {
            float t = now_ * (.5f + i * .09f) * (scan ? 1.6f : .7f) - k * .045f + i * 1.7f, r = R + .75f + .25f * std::sin(t * 1.3f + i);
            XMFLOAT4 col = red_ > .5f ? XMFLOAT4{1, .3f, .25f, 0} : XMFLOAT4{.35f, .65f, 1, 0};
            col.w = (1 - k / 10.f) * (k ? .3f : .9f) * dim;
            auto p = XMVectorSet(c.x + std::cos(t) * r, c.y + std::sin(t) * r * (.75f + .2f * std::sin(i * 2.f)), std::sin(t * 1.7f + i) * .8f, 1);
            s.orb(p, k ? .22f : .42f, col);
            if (!k) s.light(p, 2.4f, col);
        }
    }
    // Memory card style: every quarantined file is a turning block.
    float cellX(int i) const { return g.width() / 2 - 560 + 75 + (i % COLS) * 138.f; }
    int qTop() const { return std::max(0, qSel_ / COLS - 2); }
    float cellY(int i) const { return 185 + (i / COLS - qTop()) * 140.f; }
    void icons(Scene& s) {
        flat(s);
        s.fog = {.075f, .085f, .12f};
        for (int i = qTop() * COLS; i < (int)items_.size() && i < (qTop() + 3) * COLS; i++) {
            bool sel = i == qSel_;
            XMFLOAT2 p = at(cellX(i), cellY(i));
            float z = sel ? .62f + .03f * std::sin(now_ * 4) : .42f;
            Inst n; XMStoreFloat4x4(&n.w, XMMatrixScaling(z, z, z) * XMMatrixRotationY(now_ * (sel ? 1.6f : .3f) + i) * XMMatrixRotationX(-.45f) * XMMatrixTranslation(p.x, p.y, 0));
            n.color = sel ? XMFLOAT4{1, .3f, .28f, 1} : XMFLOAT4{.55f, .24f, .32f, 1};
            n.prm = {sel ? .45f : .05f, .55f, 0, 0};
            s.glass.push_back(n);
            if (sel) s.orb(XMVectorSet(p.x, p.y, .6f, 1), 1.7f, {1, .35f, .3f, .35f});
        }
    }

    // ---------- 2D ----------
    Col dimc(float a = 1) const { return rgba(.62f, .68f, .84f, a * a_); }
    Col brt(float a = 1) const { return rgba(.93f, .96f, 1, a * a_); }
    Col glow(float a = 1) const { float p = .82f + .18f * std::sin(now_ * 4); return rgba(.35f * p, .85f * p, 1 * p, a * a_); }
    void hit(float x, float y, float w, float h, int* sel, int idx, int btn) { hits_.push_back({x, y, w, h, sel, idx, btn, modal_.on}); }
    void title(const wchar_t* s) { g.heading(s, g.width() / 2 - 560, 56, 20, brt(), Align::Left, 1000); g.gradient(g.width() / 2 - 700, 92, 1100, 1.5f, rgba(.5f, .65f, 1, .7f * a_)); }
    void prompts(std::vector<std::pair<Btn, std::wstring>> v) {
        static const wchar_t* K[] = {L"Enter", L"Esc", L"T", L"S"};
        float step = 235, x = g.width() / 2 - step * v.size() / 2 + 20;
        for (auto& [b, s] : v) {
            g.button(b, x, 674, 13, a_);
            g.heading(s, x + 22, 662, 10, brt(), Align::Left, step - 40, true);
            g.heading(K[b], x + 22, 679, 8, dimc(.8f), Align::Left, step - 40, true);
            hit(x - 16, 654, step - 14, 44, nullptr, 0, b);
            x += step;
        }
    }
    void drawBoot() {
        float a = ease((now_ - 2.2f) / 1.1f) * a_, W = g.width();
        g.logo(W / 2, 285, 84, a, .5f + .5f * std::sin(now_ * 2.6f));
        g.text(L"Antivirus Scanner", W / 2, 416, 20, rgba(.6f, .75f, 1, a * .9f), Align::Center);
    }
    void drawMenu() {
        float W = g.width();
        auto m = menu();
        float step = std::min(52.f, 386.f / m.size());
        g.logo(W / 2, 62, 46, a_, .5f + .5f * std::sin(now_ * 2.6f));
        g.gradient(W / 2 - 330, 150, 660, step * m.size() + 20, rgba(.01f, .015f, .06f, .62f * a_));
        for (int i = 0; i < (int)m.size(); i++) {
            float y = 164 + i * step;
            bool s = i == menuSel_;
            if (s) g.gradient(W / 2 - 260, y - 3, 520, 44, rgba(.15f, .5f, .9f, .28f * a_));
            g.heading(m[i].name, W / 2, y + 11, 14, s ? glow() : dimc(.9f), Align::Center, 500);
            hit(W / 2 - 230, y - 6, 460, step - 2, &menuSel_, i, Cross);
        }
        g.heading(m[menuSel_].hint, W / 2, 562, 10, brt(.85f), Align::Center, 1100, true);
        std::wstring st = std::wstring(L"ClamAV: ") + (cfg.clamOld() ? std::to_wstring(cfg.clamDb.daysOld()) + L" days old, please update" : cfg.clamReady() ? L"ready" : cfg.clamPath.empty() ? L"not set up" : L"please update signatures") + L"     VirusTotal: " + (cfg.vtKey.empty() ? L"no key" : cfg.online ? L"ready" : L"off")
            + L"     MalwareBazaar: " + (cfg.mbKey.empty() ? L"no key" : cfg.online ? L"ready" : L"off");
        g.heading(st, W / 2, 594, 8, cfg.clamOld() ? rgba(1, .85f, .5f, a_) : dimc(.8f), Align::Center, 1100, true);
        prompts({{Cross, L"Select"}});
    }
    void drawUpdate() {
        float W = g.width();
        auto u = upd_.state();
        title(u.running ? L"Updating signatures" : u.ok ? L"Signatures up to date" : u.cancelled ? L"Update stopped" : L"Update failed");
        g.text(u.running ? u.step : u.result, W / 2, 440, 22, u.running || u.cancelled ? brt() : u.ok ? rgba(.55f, 1, .82f, a_) : rgba(1, .6f, .55f, a_), Align::Center, 1100);
        g.text(u.running ? L"The old signatures stay in use until the new ones are ready" : u.changed ? L"The next scan will be slower, because ClamAV checks every file again with the new signatures" : L"", W / 2, 478, 16, dimc(), Align::Center, 1100);
        if (u.running) prompts({{Circle, L"Stop"}}); else prompts({{Cross, L"Continue"}});
    }
    void drawScan() {
        float W = g.width();
        static const wchar_t* N[] = {L"", L"Finding files", L"Checking files", L"ClamAV signatures", L"Online databases", L"Finishing"};
        title(N[(int)snap_.stage]);
        if (snap_.stage != Stage::Listing && snap_.stageTotal) g.text(std::to_wstring((int)(progress() * 100)) + L"%", W / 2, 240, 34, brt(), Align::Center, 0, true);
        g.text(fileName(snap_.current), W / 2, 462, 20, brt(), Align::Center, 900);
        g.text(parentDir(snap_.current), W / 2, 490, 14, dimc(.8f), Align::Center, 900);
        if (snap_.waitSeconds) g.text(L"VirusTotal's free key allows 4 lookups a minute. Next in " + std::to_wstring(snap_.waitSeconds) + L" s", W / 2, 516, 16, rgba(1, .85f, .5f, a_), Align::Center);
        auto stat = [&](float x, const wchar_t* k, const std::wstring& v, Col c) { g.text(v, x, 552, 28, c, Align::Center, 0, true); g.text(k, x, 588, 14, dimc(), Align::Center); };
        bool part = snap_.stage != Stage::Listing && snap_.stageTotal;
        stat(W / 2 - 260, part ? L"Done in this step" : L"Files found", part ? num(snap_.stageDone) + L" / " + num(snap_.stageTotal) : num(snap_.total), brt());
        stat(W / 2, L"Detections", num(snap_.threats), snap_.threats ? rgba(1, .45f, .4f, a_) : brt());
        stat(W / 2 + 260, L"Time", duration(snap_.seconds), brt());
        if (snap_.stage == Stage::Online) prompts({{Circle, L"Stop"}, {Square, L"Skip online"}}); else prompts({{Circle, L"Stop"}});
    }
    // Says plainly what was and wasn't checked.
    std::vector<std::wstring> coverage() const {
        std::vector<std::wstring> v;
        v.push_back(num(snap_.done) + L" files checked in " + duration(snap_.seconds) + (snap_.unreadable ? L". " + num(snap_.unreadable) + (snap_.unreadable == 1 ? L" item" : L" items") + L" couldn't be opened" : L""));
        std::wstring c = snap_.clamUsed ? L"ClamAV signatures were used" : !cfg.clamReady() ? L"ClamAV was not used because it isn't set up" : L"ClamAV did not finish";
        if (snap_.clamPartial) c += L". " + num(snap_.clamPartial) + L" large or complex files were only partly checked";
        if (snap_.clamErrors) c += L". It couldn't read " + num(snap_.clamErrors);
        v.push_back(c);
        if (snap_.trusted) v.push_back(num(snap_.trusted) + (snap_.trusted == 1 ? L" file you trust was left out" : L" files you trust were left out"));
        if (snap_.candidates) v.push_back(num(snap_.onlineChecked) + L" of " + num(snap_.candidates) + L" unknown programs were looked up online" + (!cfg.online ? L" (lookups are off)" : cfg.vtKey.empty() && cfg.mbKey.empty() ? L" (no keys set)" : L""));
        for (auto& n : snap_.notes) v.push_back(n);
        return v;
    }
    void drawResults() {
        float W = g.width(), L = W / 2 - 560;
        if (det_.empty()) {
            title(snap_.cancelled ? L"Scan stopped" : L"Scan complete");
            g.heading(snap_.cancelled ? L"Nothing found before you stopped" : L"No threats found", W / 2, 420, 20, snap_.cancelled ? brt() : rgba(.55f, 1, .82f, a_), Align::Center, 1100);
            float y = 466;
            for (auto& s : coverage()) { g.text(s, W / 2, y, 17, brt(.85f), Align::Center, 1000); y += 26; if (y > 600) break; }
            prompts({{Cross, L"Continue"}});
            return;
        }
        size_t bad = std::count_if(det_.begin(), det_.end(), [](auto& d) { return d.malicious; }), sus = det_.size() - bad;
        std::wstring t = bad ? num(bad) + (bad == 1 ? L" threat found" : L" threats found") : L"";
        if (sus) t += (bad ? L", " : L"") + num(sus) + L" suspicious";
        title((t + (snap_.cancelled ? L" (stopped early)" : L"")).c_str());
        const int ROWS = 7;
        int n = (int)det_.size(), top = std::clamp(resSel_ - ROWS / 2, 0, std::max(0, n - ROWS));
        g.rect(L - 12, 108, 1144, ROWS * 44.f + 12, rgba(.02f, .01f, .04f, .5f * a_));
        for (int i = top; i < n && i < top + ROWS; i++) {
            auto& d = det_[i];
            float y = 116 + (i - top) * 44.f;
            bool s = i == resSel_;
            if (s) g.rect(L - 12, y - 2, 1144, 42, rgba(.9f, .25f, .25f, .22f * a_));
            g.rect(L, y + 8, 5, 22, d.malicious ? rgba(1, .3f, .28f, a_) : rgba(1, .75f, .3f, a_));
            g.text(fileName(d.path), L + 18, y + 6, 20, s ? brt() : dimc(), Align::Left, 400, s);
            g.text(d.threat, L + 436, y + 8, 17, s ? brt() : dimc(), Align::Left, 390);
            g.text(d.status.empty() ? d.source : d.status, L + 1112, y + 8, 17, d.status.empty() ? dimc() : rgba(.5f, 1, .8f, a_), Align::Right, 270);
            hit(L - 12, y - 2, 1144, 42, &resSel_, i, -1);
        }
        if (n > ROWS) g.text(std::to_wstring(resSel_ + 1) + L" / " + std::to_wstring(n), L + 1120, 58, 17, dimc(), Align::Right);
        auto& d = det_[resSel_];
        g.rect(L - 12, 438, 1144, 156, rgba(.02f, .01f, .04f, .5f * a_));
        g.text(d.path, L + 6, 448, 16, brt(), Align::Left, 1108);
        g.text(d.detail, L + 6, 474, 16, dimc(), Align::Left, 1108);
        g.text((d.malicious ? L"Known threat, found by " : L"Suspicious, not proven harmful. Found by ") + d.source, L + 6, 500, 16, d.malicious ? rgba(1, .55f, .5f, a_) : rgba(1, .8f, .45f, a_), Align::Left, 1108);
        std::wstring cov; for (auto& s : coverage()) cov += (cov.empty() ? L"" : L".  ") + s;
        g.text(cov, L + 6, 534, 14, dimc(.85f), Align::Left, 1108, false, true);
        std::vector<std::pair<Btn, std::wstring>> p;
        if (d.status.empty()) p.push_back({Cross, L"Quarantine"});
        p.push_back({Circle, L"Back"}); p.push_back({Triangle, L"Options"});
        if (std::any_of(det_.begin(), det_.end(), [](auto& x) { return x.malicious && x.status.empty(); })) p.push_back({Square, L"Quarantine all threats"});
        prompts(p);
    }
    void drawQuarantine() {
        float W = g.width(), L = W / 2 - 560;
        title(L"Quarantine");
        if (items_.empty()) { g.text(L"Nothing in quarantine", W / 2, 330, 26, dimc(), Align::Center); prompts({{Circle, L"Back"}}); return; }
        for (int i = qTop() * COLS; i < (int)items_.size() && i < (qTop() + 3) * COLS; i++) {
            g.text(fileName(items_[i].path), cellX(i), cellY(i) + 48, 13, i == qSel_ ? brt() : dimc(.85f), Align::Center, 126);
            hit(cellX(i) - 66, cellY(i) - 62, 132, 130, &qSel_, i, -1);
        }
        auto& q = items_[qSel_];
        float x = L + 730, w = 392;
        g.rect(x - 16, 116, w + 28, 420, rgba(.03f, .04f, .08f, .5f * a_));
        g.text(fileName(q.path), x, 130, 22, brt(), Align::Left, w, true);
        float y = 172;
        auto row = [&](const wchar_t* k, const std::wstring& v, float h) { g.text(k, x, y, 13, glow(.8f)); g.text(v, x, y + 17, 16, brt(.9f), Align::Left, w, false, h > 50); y += h; };
        row(L"Threat", q.threat, 48); row(L"Found by", q.source, 48); row(L"Date", q.date, 48); row(L"Size", bytes(q.size), 48);
        row(L"Original folder", parentDir(q.path), 84); row(L"SHA-256", wide(q.sha), 80);
        g.text(num(items_.size()) + (items_.size() == 1 ? L" file" : L" files"), L + 1120, 58, 17, dimc(), Align::Right);
        prompts({{Cross, L"Restore"}, {Circle, L"Back"}, {Square, L"Delete"}});
    }
    void drawSettings() {
        float L = g.width() / 2 - 560;
        title(L"System Configuration");
        auto r = settings();
        for (int i = 0; i < (int)r.size(); i++) {
            float y = 122 + i * 46.f;
            bool s = i == setSel_;
            if (s) g.gradient(L - 140, y - 5, 900, 43, rgba(.15f, .5f, .9f, .28f * a_));
            g.text(r[i].name, L + 10, y, 25, s ? glow() : dimc(), Align::Left, 0, s);
            g.text(r[i].value, L + 330, y + 2, 22, r[i].good ? brt() : rgba(1, .8f, .5f, a_), Align::Left, 260);
            hit(L - 10, y - 7, 640, 45, &setSel_, i, Cross);
        }
        g.text(r[setSel_].hint, L + 10, 548, 17, brt(.85f), Align::Left, 1100);
        prompts({{Cross, L"Change"}, {Circle, L"Back"}});
    }
    void drawTrusted() {
        float W = g.width(), L = W / 2 - 560;
        title(L"Trusted Files");
        auto v = trust_.list();
        if (v.empty()) { g.text(L"You haven't trusted any files", W / 2, 330, 26, dimc(), Align::Center); prompts({{Circle, L"Back"}}); return; }
        const int ROWS = 9;
        int n = (int)v.size(), top = std::clamp(trustSel_ - ROWS / 2, 0, std::max(0, n - ROWS));
        g.rect(L - 12, 108, 1144, ROWS * 44.f + 12, rgba(.02f, .03f, .08f, .6f * a_));
        for (int i = top; i < n && i < top + ROWS; i++) {
            float y = 116 + (i - top) * 44.f;
            bool s = i == trustSel_;
            if (s) g.rect(L - 12, y - 2, 1144, 42, rgba(.15f, .5f, .9f, .28f * a_));
            g.text(fileName(v[i].path), L + 18, y + 6, 20, s ? brt() : dimc(), Align::Left, 400, s);
            g.text(v[i].reason, L + 436, y + 8, 17, s ? brt() : dimc(), Align::Left, 390);
            g.text(v[i].date, L + 1112, y + 8, 17, dimc(), Align::Right, 270);
            hit(L - 12, y - 2, 1144, 42, &trustSel_, i, -1);
        }
        g.text(num(n) + (n == 1 ? L" file" : L" files"), L + 1120, 58, 17, dimc(), Align::Right);
        auto& e = v[trustSel_];
        g.text(e.path, L + 6, 532, 16, brt(), Align::Left, 1108);
        g.text(e.evenThreat ? L"Never reported unless its contents change" : L"Reported again if its contents change or it becomes a known threat", L + 6, 558, 16, dimc(), Align::Left, 1108);
        prompts({{Cross, L"Stop trusting"}, {Circle, L"Back"}, {Triangle, L"Open folder"}});
    }
    void drawModal() {
        float W = g.width();
        g.rect(0, 0, W, 720, rgba(0, 0, .02f, .72f));
        if (int n = (int)modal_.opts.size()) {
            float h = 150 + n * 48.f, y = 350 - h / 2;
            g.rect(W / 2 - 330, y, 660, h, rgba(.04f, .06f, .15f, .96f));
            g.frame(W / 2 - 330, y, 660, h, rgba(.45f, .6f, 1, .7f));
            g.text(modal_.title, W / 2, y + 22, 25, brt(), Align::Center, 600, true);
            for (int i = 0; i < n; i++) {
                float r = y + 76 + i * 48.f;
                bool s = i == modal_.sel;
                if (s) g.gradient(W / 2 - 280, r - 5, 560, 42, rgba(.15f, .5f, .9f, .35f));
                g.text(modal_.opts[i].name, W / 2, r, 22, s ? glow() : dimc(.9f), Align::Center, 560, s);
                hit(W / 2 - 280, r - 6, 560, 46, &modal_.sel, i, Cross);
            }
            g.button(Cross, W / 2 - 130, y + h - 32, 13, 1); g.heading(L"Select", W / 2 - 108, y + h - 37, 10, brt(), Align::Left, 0, true);
            g.button(Circle, W / 2 + 40, y + h - 32, 13, 1); g.heading(L"Cancel", W / 2 + 62, y + h - 37, 10, brt(), Align::Left, 0, true);
            hit(W / 2 - 150, y + h - 54, 160, 44, nullptr, 0, Cross); hit(W / 2 + 20, y + h - 54, 170, 44, nullptr, 0, Circle);
            return;
        }
        g.rect(W / 2 - 330, 230, 660, 240, rgba(.04f, .06f, .15f, .96f));
        g.frame(W / 2 - 330, 230, 660, 240, rgba(.45f, .6f, 1, .7f));
        g.heading(modal_.title, W / 2, 264, 16, brt(), Align::Center, 600);
        g.text(modal_.body, W / 2, 306, 17, brt(.85f), Align::Center, 580, false, true);
        const std::pair<Btn, std::wstring> v[] = {{Cross, modal_.ok}, {Circle, L"Cancel"}};
        for (int i = 0; i < 2; i++) {
            float x = W / 2 - 170 + i * 210.f;
            g.button(v[i].first, x, 432, 13, 1);
            g.heading(v[i].second, x + 22, 427, 10, brt(), Align::Left, 170, true);
            hit(x - 20, 410, 170, 44, nullptr, 0, v[i].first);
        }
    }
};

static App* app;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (app) switch (m) {
    case WM_KEYDOWN: {
        bool rep = l & (1 << 30);
        switch (w) {
        case VK_UP: app->press(Up); break; case VK_DOWN: app->press(Down); break;
        case VK_LEFT: app->press(Left); break; case VK_RIGHT: app->press(Right); break;
        case VK_RETURN: case VK_SPACE: if (!rep) app->press(Cross); break;
        case VK_ESCAPE: case VK_BACK: if (!rep) app->press(Circle); break;
        case 'T': if (!rep) app->press(Triangle); break;
        case 'S': if (!rep) app->press(Square); break;
        case VK_F11: if (!rep) {
            static WINDOWPLACEMENT wp{sizeof wp};
            LONG_PTR st = GetWindowLongPtrW(h, GWL_STYLE);
            if (st & WS_OVERLAPPEDWINDOW) {
                MONITORINFO mi{sizeof mi};
                GetWindowPlacement(h, &wp); GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mi);
                SetWindowLongPtrW(h, GWL_STYLE, st & ~WS_OVERLAPPEDWINDOW);
                SetWindowPos(h, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top, SWP_FRAMECHANGED);
            } else { SetWindowLongPtrW(h, GWL_STYLE, st | WS_OVERLAPPEDWINDOW); SetWindowPlacement(h, &wp); SetWindowPos(h, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED); }
        } break;
        }
        return 0;
    }
    case WM_MOUSEMOVE: {
        static LPARAM last = -1;            // Windows repeats this message without real movement
        if (last != -1 && l != last) app->mouse(app->g.toUi(GET_X_LPARAM(l)), app->g.toUi(GET_Y_LPARAM(l)), false, 0);
        last = l;
        return 0;
    }
    case WM_LBUTTONDOWN: app->mouse(app->g.toUi(GET_X_LPARAM(l)), app->g.toUi(GET_Y_LPARAM(l)), true, 0); return 0;
    case WM_RBUTTONDOWN: app->press(Circle); return 0;
    case WM_MOUSEWHEEL: app->mouse(0, 0, false, GET_WHEEL_DELTA_WPARAM(w)); return 0;
    case WM_SIZE: if (w != SIZE_MINIMIZED) app->g.resize(); return 0;
    case WM_ACTIVATE: app->focused = LOWORD(w) != WA_INACTIVE; if (app->focused) app->reloadConfig(); return 0;
    case WM_DROPFILES: {
        std::vector<ScanRoot> r;
        UINT n = DragQueryFileW((HDROP)w, ~0u, nullptr, 0);
        for (UINT i = 0; i < n; i++) { std::wstring p(DragQueryFileW((HDROP)w, i, nullptr, 0) + 1, 0); DragQueryFileW((HDROP)w, i, p.data(), (UINT)p.size()); p.pop_back(); r.push_back({p}); }
        DragFinish((HDROP)w);
        app->drop(std::move(r));
        return 0;
    }
    }
    if (m == WM_GETMINMAXINFO) { ((MINMAXINFO*)l)->ptMinTrackSize = {980, 600}; return 0; }
    if (m == WM_SYSCOMMAND && (w & 0xFFF0) == SC_KEYMENU) return 0;
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}
static void gamepad() {
    static auto get = [] { HMODULE x = LoadLibraryExW(L"xinput1_4.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32); return x ? (DWORD(WINAPI*)(DWORD, XINPUT_STATE*))GetProcAddress(x, "XInputGetState") : nullptr; }();
    static WORD old = 0; static ULONGLONG retry = 0, rep = 0;
    ULONGLONG now = GetTickCount64();
    if (!get || now < retry) return;
    XINPUT_STATE s{};
    if (get(0, &s)) { retry = now + 2000; old = 0; return; }
    WORD b = s.Gamepad.wButtons;
    if (s.Gamepad.sThumbLY > 18000) b |= XINPUT_GAMEPAD_DPAD_UP;
    if (s.Gamepad.sThumbLY < -18000) b |= XINPUT_GAMEPAD_DPAD_DOWN;
    if (s.Gamepad.sThumbLX < -18000) b |= XINPUT_GAMEPAD_DPAD_LEFT;
    if (s.Gamepad.sThumbLX > 18000) b |= XINPUT_GAMEPAD_DPAD_RIGHT;
    static const struct { WORD k; Btn v; } M[] = {{XINPUT_GAMEPAD_DPAD_UP, Up}, {XINPUT_GAMEPAD_DPAD_DOWN, Down}, {XINPUT_GAMEPAD_DPAD_LEFT, Left}, {XINPUT_GAMEPAD_DPAD_RIGHT, Right},
        {XINPUT_GAMEPAD_A, Cross}, {XINPUT_GAMEPAD_B, Circle}, {XINPUT_GAMEPAD_Y, Triangle}, {XINPUT_GAMEPAD_X, Square}};
    WORD fresh = b & ~old;
    if (fresh) rep = now + 400;
    else if ((b & 15) && now > rep) { fresh = b & 15; rep = now + 110; }
    old = b;
    for (auto& [k, v] : M) if (fresh & k) app->press(v);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
    wchar_t exe[4096]; GetModuleFileNameW(nullptr, exe, 4096);
    WNDCLASSW wc{}; wc.lpfnWndProc = proc; wc.hInstance = inst; wc.lpszClassName = L"VigilWindow"; wc.hCursor = LoadCursorW(nullptr, IDC_ARROW); wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    RegisterClassW(&wc);
    UINT dpi = GetDpiForSystem();
    HWND h = CreateWindowExW(WS_EX_ACCEPTFILES, wc.lpszClassName, L"Vigil Hawk", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(1280, dpi, 96), MulDiv(760, dpi, 96), nullptr, nullptr, inst, nullptr);
    {
        App a;
        a.hwnd = h;
        if (!a.g.init(h)) { MessageBoxW(h, L"Vigil Hawk couldn't start Direct3D 11 graphics.", L"Vigil Hawk", MB_ICONERROR); return 1; }
        a.init(pickDataDir(parentDir(exe)));
        app = &a;
        ShowWindow(h, SW_SHOW);
        // Paths given on the command line are scanned straight away
        int argc = 0;
        if (LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
            std::vector<ScanRoot> r;
            for (int i = 1; i < argc; i++) {
                wchar_t full[4096];
                if (GetFullPathNameW(argv[i], 4096, full, nullptr) && exists(full)) r.push_back({full});
            }
            LocalFree(argv);
            a.drop(std::move(r));
        }
        MSG m{};
        while (m.message != WM_QUIT) {
            while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) { if (m.message == WM_QUIT) break; TranslateMessage(&m); DispatchMessageW(&m); }
            if (m.message == WM_QUIT) break;
            if (IsIconic(h)) { Sleep(50); continue; }
            if (a.focused) gamepad();
            a.frame();
        }
        app = nullptr;
    }       // a running scan is stopped and joined here
    CoUninitialize();
    return 0;
}
