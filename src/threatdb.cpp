#include "threatdb.h"
#include <winhttp.h>
#include <ctime>

// ---------- JSON ----------
static const Json NIL;
const Json& Json::operator[](const std::string& k) const { auto i = obj.find(k); return i == obj.end() ? NIL : i->second; }
const Json& Json::operator[](size_t i) const { return i < arr.size() ? arr[i] : NIL; }

namespace {
struct Parser {
    const std::string& s;
    size_t p = 0;
    void ws() { while (p < s.size() && strchr(" \t\r\n", s[p]) && s[p]) p++; }
    bool lit(const char* t) { size_t n = strlen(t); if (s.compare(p, n, t)) return false; p += n; return true; }
    bool hex4(unsigned& v) {
        if (p + 4 > s.size()) return false;
        v = 0;
        for (int i = 0; i < 4; i++) {
            char c = s[p++];
            if (!isxdigit((unsigned char)c)) return false;
            v = v * 16 + (c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
        }
        return true;
    }
    bool string(std::string& o) {
        if (p >= s.size() || s[p] != '"') return false;
        for (p++; p < s.size();) {
            char c = s[p++];
            if (c == '"') return true;
            if (c != '\\') { o += c; continue; }
            if (p >= s.size()) return false;
            switch (c = s[p++]) {
            case 'n': o += '\n'; break; case 't': o += '\t'; break; case 'r': o += '\r'; break;
            case 'b': case 'f': o += ' '; break;
            case 'u': {
                unsigned u, l;
                if (!hex4(u)) return false;
                std::wstring w(1, (wchar_t)u);
                if (u >= 0xD800 && u < 0xDC00 && s.compare(p, 2, "\\u") == 0) { p += 2; if (!hex4(l)) return false; w += (wchar_t)l; }
                o += utf8(w);
                break;
            }
            default: o += c;
            }
        }
        return false;
    }
    bool value(Json& v, int depth) {
        if (depth > 64) return false;
        ws();
        if (p >= s.size()) return false;
        char c = s[p];
        if (c == '"') { v.type = Json::Str; return string(v.str); }
        if (c == '{' || c == '[') {
            bool ob = c == '{';
            char end = ob ? '}' : ']';
            v.type = ob ? Json::Obj : Json::Arr;
            p++; ws();
            if (p < s.size() && s[p] == end) { p++; return true; }
            for (;;) {
                Json child; std::string k;
                if (ob) { ws(); if (!string(k)) return false; ws(); if (p >= s.size() || s[p++] != ':') return false; }
                if (!value(child, depth + 1)) return false;
                if (ob) v.obj[k] = std::move(child); else v.arr.push_back(std::move(child));
                ws();
                if (p >= s.size()) return false;
                c = s[p++];
                if (c == end) return true;
                if (c != ',') return false;
            }
        }
        if (lit("true")) { v.type = Json::Bool; v.num = 1; return true; }
        if (lit("false")) { v.type = Json::Bool; return true; }
        if (lit("null")) return true;
        char* e = nullptr;
        v.num = strtod(s.c_str() + p, &e);
        if (e == s.c_str() + p) return false;
        p = e - s.c_str();
        v.type = Json::Num;
        return true;
    }
};
}
bool Json::parse(const std::string& s, Json& out) {
    Parser q{s};
    if (!q.value(out, 0)) return false;
    q.ws();
    return q.p == s.size();
}

// ---------- HTTPS ----------
struct Inet { HINTERNET h; ~Inet() { if (h) WinHttpCloseHandle(h); } operator HINTERNET() const { return h; } };

static int https(const wchar_t* host, const wchar_t* verb, const std::wstring& path, const std::wstring& headers, std::string body, std::string& reply) {
    Inet s{WinHttpOpen(L"VigilHawk/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, nullptr, nullptr, 0)};
    if (!s) return 0;
    WinHttpSetTimeouts(s, 8000, 8000, 10000, 15000);
    Inet c{WinHttpConnect(s, host, INTERNET_DEFAULT_HTTPS_PORT, 0)};
    if (!c) return 0;
    Inet r{WinHttpOpenRequest(c, verb, path.c_str(), nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE)};
    if (!r) return 0;
    DWORD never = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;     // never forward the API key elsewhere
    WinHttpSetOption(r, WINHTTP_OPTION_REDIRECT_POLICY, &never, sizeof never);
    if (!WinHttpSendRequest(r, headers.c_str(), (DWORD)-1, body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) || !WinHttpReceiveResponse(r, nullptr)) return 0;
    DWORD code = 0, n = sizeof code;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &code, &n, nullptr);
    char b[16384];
    while (WinHttpReadData(r, b, sizeof b, &n) && n && reply.size() < (8u << 20)) reply.append(b, n);
    return (int)code;
}

static bool commonErrors(int status, Lookup& l, const char* who) {
    l.http = status;
    if (status == 0) { l.detail = std::string("Couldn't reach ") + who; l.stop = true; return true; }
    if (status == 401 || status == 403) { l.detail = std::string(who) + " rejected the key"; l.stop = true; return true; }
    if (status == 429) { l.detail = std::string(who) + " quota used up"; l.stop = true; return true; }
    return false;
}
// A few hits out of ~70 engines is often a false alarm, especially for unsigned game tools.
Verdict virusTotalVerdict(int flagged) {
    return flagged >= VT_THREAT_ENGINES ? Verdict::Malicious : flagged > 0 ? Verdict::Suspicious : Verdict::Clean;
}
Lookup parseVirusTotal(int status, const std::string& body) {
    Lookup l;
    if (commonErrors(status, l, "VirusTotal")) return l;
    if (status == 404) { l.verdict = Verdict::Unknown; return l; }
    Json j;
    if (status != 200 || !Json::parse(body, j)) { l.detail = "Unexpected reply from VirusTotal"; return l; }
    const Json& a = j["data"]["attributes"];
    const Json& st = a["last_analysis_stats"];
    if (st.type != Json::Obj) { l.detail = "Unexpected reply from VirusTotal"; return l; }
    int bad = (int)st["malicious"].num, sus = (int)st["suspicious"].num;
    int all = bad + sus + (int)st["undetected"].num + (int)st["harmless"].num;
    l.verdict = virusTotalVerdict(bad + sus);
    l.name = oneLine(a["popular_threat_classification"]["suggested_threat_label"].str);
    if (l.name.empty() && bad + sus) l.name = "Flagged by antivirus engines";
    l.detail = std::to_string(bad + sus) + " of " + std::to_string(all) + " engines flagged it";
    return l;
}
Lookup parseMalwareBazaar(int status, const std::string& body) {
    Lookup l;
    if (commonErrors(status, l, "MalwareBazaar")) return l;
    Json j;
    if (status != 200 || !Json::parse(body, j)) { l.detail = "Unexpected reply from MalwareBazaar"; return l; }
    const std::string& q = j["query_status"].str;
    if (q == "hash_not_found" || q == "no_results") { l.verdict = Verdict::Unknown; return l; }
    if (q != "ok") { l.detail = "MalwareBazaar: " + oneLine(q); return l; }
    l.verdict = Verdict::Malicious;
    l.name = oneLine(j["data"][0]["signature"].str);
    if (l.name.empty()) l.name = "Known malware sample";
    l.detail = "Listed in the MalwareBazaar sample database";
    return l;
}
Lookup askVirusTotal(const std::string& key, const std::string& sha) {
    std::string r;
    int c = https(L"www.virustotal.com", L"GET", L"/api/v3/files/" + wide(sha), L"accept: application/json\r\nx-apikey: " + wide(key), {}, r);
    return parseVirusTotal(c, r);
}
Lookup askMalwareBazaar(const std::string& key, const std::string& sha) {
    std::string r;
    int c = https(L"mb-api.abuse.ch", L"POST", L"/api/v1/", L"Content-Type: application/x-www-form-urlencoded\r\nAuth-Key: " + wide(key), "query=get_info&hash=" + sha, r);
    return parseMalwareBazaar(c, r);
}

// ---------- cache ----------
void LookupCache::load(const std::wstring& f) {
    file_ = f;
    m_.clear();
    long long now = time(nullptr);
    for (auto& line : split(readText(f), '\n')) {
        auto v = split(line, '\t');
        if (v.size() < 5) continue;
        long long t = atoll(v[1].c_str());
        int k = atoi(v[2].c_str());
        if (now - t > 7 * 86400 || k < 0 || k > (int)Verdict::Unknown) continue;
        Lookup l; l.verdict = (Verdict)k; l.name = v[3]; l.detail = v[4]; l.http = 200;
        // Rate saved VirusTotal answers by the current rule, not the one in force when they were saved.
        if (v[0].rfind("vt:", 0) == 0 && l.verdict != Verdict::Unknown) l.verdict = virusTotalVerdict(atoi(l.detail.c_str()));
        m_[v[0]] = {t, l};
    }
    std::string all;      // rewrite without the expired lines
    for (auto& [k, e] : m_) all += k + "\t" + std::to_string(e.first) + "\t" + std::to_string((int)e.second.verdict) + "\t" + e.second.name + "\t" + e.second.detail + "\n";
    if (!m_.empty()) writeText(f, all);
}
bool LookupCache::get(const std::string& svc, const std::string& sha, Lookup& o) const {
    auto i = m_.find(svc + ":" + sha);
    if (i == m_.end()) return false;
    o = i->second.second;
    return true;
}
void LookupCache::put(const std::string& svc, const std::string& sha, const Lookup& l) {
    if (l.verdict == Verdict::Error) return;
    long long t = time(nullptr);
    std::string k = svc + ":" + sha;
    m_[k] = {t, l};
    writeText(file_, k + "\t" + std::to_string(t) + "\t" + std::to_string((int)l.verdict) + "\t" + l.name + "\t" + l.detail + "\n", true);
}

// ---------- ClamAV ----------
// "C:\file.exe: Win.Test.EICAR_HDB-1 FOUND" / "C:\file.txt: OK" / "C:\x: Can't open file ERROR"
bool parseClamLine(const std::string& line, std::string& path, std::string& threat, ClamHit& hit) {
    size_t c = line.rfind(": ");
    if (c == line.npos || c < 3) return false;
    std::string tail = line.substr(c + 2);
    auto ends = [&](const char* e) { size_t n = strlen(e); return tail.size() >= n && !tail.compare(tail.size() - n, n, e); };
    threat.clear(); hit = ClamHit::Ok;
    if (tail == "Virus(es) detected ERROR") return false;       // repeats the FOUND line before it
    if (tail.rfind("Heuristics.Limits.Exceeded", 0) == 0) hit = tail.find("MaxScanTime") != tail.npos ? ClamHit::TimedOut : ClamHit::Partial;
    else if (ends(" FOUND")) { hit = ClamHit::Found; threat = tail.substr(0, tail.size() - 6); }
    else if (ends("ERROR")) hit = ClamHit::Error;
    else if (tail != "OK" && tail != "Empty file" && tail != "Excluded" && tail != "Symbolic link") return false;
    path = line.substr(0, c);
    return true;
}
void clearFolder(const std::wstring& dir) {
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring n = fd.cFileName, p = dir + L"\\" + n;
        if (n == L"." || n == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) clearFolder(p); else DeleteFileW(longPath(p).c_str());
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    RemoveDirectoryW(longPath(dir).c_str());
}
int runHidden(std::wstring cmd, const std::atomic<bool>& cancel, const std::function<void(const std::string&)>& onLine, DWORD* error) {
    auto fail = [&] { if (error) *error = GetLastError(); return -1; };
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 1 << 16)) return fail();
    Handle r(rd), w(wr);
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    Handle nul(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr));
    STARTUPINFOW si{}; si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = nul.h; si.hStdInput = nul.h;
    PROCESS_INFORMATION pi{};
    // The job ends the program if Vigil Hawk is closed first.
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ji{};
    ji.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &ji, sizeof ji);
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) return fail();
    Handle proc(pi.hProcess), th(pi.hThread);
    AssignProcessToJobObject(job.h, pi.hProcess);
    // Without this Windows slows the work right down whenever Vigil Hawk is minimised.
    PROCESS_POWER_THROTTLING_STATE pt{PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED, 0};
    SetProcessInformation(pi.hProcess, ProcessPowerThrottling, &pt, sizeof pt);
    ResumeThread(pi.hThread);
    w.close();

    std::string buf;
    char b[8192];
    for (;;) {
        if (cancel) { TerminateJobObject(job.h, 99); break; }
        DWORD avail = 0, n = 0;
        if (!PeekNamedPipe(r.h, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (!avail) { Sleep(20); continue; }
        if (!ReadFile(r.h, b, sizeof b, &n, nullptr) || !n) break;
        buf.append(b, n);
        size_t e;
        while ((e = buf.find_first_of("\r\n")) != buf.npos) {       // progress lines end in \r alone
            std::string line = buf.substr(0, e);
            buf.erase(0, e + 1);
            if (!line.empty()) onLine(line);
        }
    }
    DWORD code = 99;
    WaitForSingleObject(proc.h, 5000);
    GetExitCodeProcess(proc.h, &code);
    return (int)code;
}
ClamResult runClam(const std::wstring& exe, const std::wstring& db, const std::wstring& workDir, const std::vector<std::wstring>& files, const std::atomic<bool>& cancel,
                   const std::function<void(const std::wstring&, const std::string&, ClamHit)>& onFile) {
    ClamResult res;
    std::string list;
    for (auto& f : files) list += utf8(f) + "\n";
    makeDirs(workDir);
    std::wstring listFile = workDir + L"\\list.txt";
    struct Clean { std::wstring d; ~Clean() { clearFolder(d); } } clean{workDir};
    if (!writeText(listFile, list)) { res.problem = L"Couldn't write the ClamAV file list"; return res; }

    std::wstring cmd = L"\"" + exe + L"\" --stdout --no-summary --max-scantime=15000 --alert-exceeds-max=yes \"--tempdir=" + workDir + L"\" \"--file-list=" + listFile + L"\"";
    if (!db.empty()) cmd += L" \"--database=" + db + L"\"";
    size_t lines = 0;
    DWORD err = 0;
    int code = runHidden(cmd, cancel, [&](const std::string& line) {
        std::string p, t; ClamHit hit;
        if (!parseClamLine(line, p, t, hit)) return;
        lines++;
        std::wstring wp = wide(p);
        if (wp.rfind(L"\\\\?\\", 0) == 0) wp = wp.substr(4);
        onFile(wp, t, hit);
    }, &err);
    if (code == -1) { res.problem = L"Couldn't start ClamAV (Windows error " + std::to_wstring(err) + L")"; return res; }
    // 0 = clean, 1 = something found, 2 = some errors (reported per file)
    res.ran = code == 0 || code == 1 || (code == 2 && lines);
    if (!res.ran && !cancel) res.problem = L"ClamAV stopped with error " + std::to_wstring(code);
    return res;
}
