#include "signatures.h"
#include "threatdb.h"

std::wstring updateStep(const std::string& l) {
    auto has = [&](const char* s) { return l.find(s) != l.npos; };
    size_t b = l.rfind(']');
    if (has("ETA:") && b != l.npos) {
        std::string t = l.substr(b + 1);
        t.erase(0, t.find_first_not_of(' ') == t.npos ? t.size() : t.find_first_not_of(' '));
        return t.empty() ? L"" : L"Downloading  " + wide(oneLine(t));
    }
    if (has("Testing database")) return L"Checking the new signatures";
    if (has("available for") || has("Downloading") || has("Retrieving")) return L"Downloading new signatures";
    return L"";
}
std::wstring updateProblem(const std::string& o) {
    auto has = [&](const char* s) { return o.find(s) != o.npos; };
    if (has("cool-down") || has("cool down") || has("429") || has("rate limit")) return L"ClamAV's server asked us to wait. Try again in a few hours";
    if (has("resolve host") || has("connect to") || has("Connection") || has("timed out") || has("Timeout") || has("Can't download")) return L"Couldn't reach ClamAV's server. Check the internet connection";
    if (has("No space") || has("disk")) return L"There may not be enough free disk space";
    return L"";
}

// Starts from the signatures ClamAV already has, so only what changed since then is downloaded.
static bool seed(const std::wstring& from, const std::wstring& to, const std::atomic<bool>& cancel) {
    auto copy = [&](const std::wstring& n) {
        std::wstring part = to + L"\\" + n + L".part";
        if (!CopyFileW((from + L"\\" + n).c_str(), part.c_str(), FALSE)) return false;
        if (MoveFileExW(part.c_str(), (to + L"\\" + n).c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
        DeleteFileW(part.c_str());
        return false;
    };
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((from + L"\\*.sign").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) { do copy(fd.cFileName); while (FindNextFileW(h, &fd)); FindClose(h); }
    for (std::wstring n : {L"bytecode", L"main", L"daily"}) {       // daily last: the folder only counts as complete with it
        if (cancel) return false;
        bool cld = exists(from + L"\\" + n + L".cld");
        if (!cld && !exists(from + L"\\" + n + L".cvd")) continue;
        if (!copy(n + (cld ? L".cld" : L".cvd"))) return false;
        DeleteFileW((to + L"\\" + n + (cld ? L".cvd" : L".cld")).c_str());
    }
    return true;
}

void Updater::start(const Config& cfg) {
    if (running_) return;
    if (th_.joinable()) th_.join();
    { std::lock_guard l(m_); s_ = {}; s_.step = L"Asking ClamAV for the latest version"; }
    cancel_ = false; running_ = true;
    th_ = std::thread([this, cfg] { run(cfg); running_ = false; });
}
void Updater::run(const Config& cfg) {
    auto finish = [&](bool ok, const std::wstring& r) { std::lock_guard l(m_); s_.ok = ok; s_.cancelled = cancel_ && !ok; s_.result = s_.cancelled ? L"Stopped. The old signatures are still in use" : r; };
    std::wstring bin = parentDir(cfg.clamPath), own = cfg.ownDb(), conf = cfg.dataDir + L"\\freshclam.conf";
    if (cfg.clamPath.empty() || !exists(cfg.freshclam())) return finish(false, L"ClamAV's updater, freshclam.exe, wasn't found");
    if (!makeDirs(own) || !writeText(conf, "# Written by Vigil Hawk before each update\nDatabaseMirror database.clamav.net\n")) return finish(false, L"Couldn't write to Vigil Hawk's data folder");
    ClamDb shared = readClamDb(bin + L"\\database"), mine = readClamDb(own);
    if (shared.version > mine.version) {
        step(L"Copying the current signatures");
        if (!seed(shared.dir, own, cancel_)) return finish(false, L"Couldn't copy the current signatures");
        mine = readClamDb(own);
        step(L"Asking ClamAV for the latest version");
    }
    std::string out;
    std::wstring cmd = L"\"" + cfg.freshclam() + L"\" --stdout --show-progress \"--config-file=" + conf + L"\" \"--datadir=" + own + L"\"";
    if (exists(bin + L"\\certs")) cmd += L" \"--cvdcertsdir=" + bin + L"\\certs\"";
    DWORD err = 0;
    int code = runHidden(cmd, cancel_, [&](const std::string& l) {
        auto s = updateStep(l);
        if (!s.empty()) step(s);
        if (l.find("ETA:") == l.npos && out.size() < 65536) out += oneLine(l) + "\n";
    }, &err);
    writeText(cfg.dataDir + L"\\update-log.txt", utf8(timeStamp()) + "  exit code " + std::to_string(code) + "\n" + out);
    WIN32_FIND_DATAW fd;            // a stopped download leaves its work folder behind
    HANDLE h = FindFirstFileW((own + L"\\tmp.*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) { do if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) clearFolder(own + L"\\" + fd.cFileName); while (FindNextFileW(h, &fd)); FindClose(h); }
    ClamDb now = readClamDb(own);
    if (code == -1) return finish(false, L"Couldn't start ClamAV's updater (Windows error " + std::to_wstring(err) + L")");
    if (code != 0 || !now.version) {
        auto p = updateProblem(out);
        return finish(false, p.empty() ? L"ClamAV's updater stopped with error " + std::to_wstring(code) + L". See update-log.txt in the data folder" : p);
    }
    std::wstring v = L"version " + std::to_wstring(now.version) + L" from " + now.date;
    { std::lock_guard l(m_); s_.changed = now.version > mine.version; }
    finish(true, now.version > mine.version ? L"Now using " + v : L"You already have the latest: " + v);
}
