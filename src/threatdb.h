#pragma once
#include "util.h"
#include <atomic>
#include <functional>
#include <map>
#include <memory>

// Minimal JSON reader, enough for the lookup services' replies.
struct Json {
    enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
    double num = 0;
    std::string str;
    std::vector<Json> arr;
    std::map<std::string, Json> obj;
    const Json& operator[](const std::string& k) const;
    const Json& operator[](size_t i) const;
    static bool parse(const std::string& s, Json& out);
};

enum class Verdict { Clean, Suspicious, Malicious, Unknown, Error };
struct Lookup {
    Verdict verdict = Verdict::Error;
    std::string name, detail;
    int http = 0;               // 0 when the service could not be reached
    bool stop = false;          // bad key or quota used up: don't ask again this scan
};

// How many VirusTotal engines must flag a file before it counts as a known threat. Fewer than this is only suspicious.
constexpr int VT_THREAT_ENGINES = 10;
Verdict virusTotalVerdict(int flagged);
Lookup parseVirusTotal(int status, const std::string& body);
Lookup parseMalwareBazaar(int status, const std::string& body);
Lookup askVirusTotal(const std::string& key, const std::string& sha);
Lookup askMalwareBazaar(const std::string& key, const std::string& sha);

// Remembers answers for a week so repeat scans don't spend the free quota.
class LookupCache {
public:
    void load(const std::wstring& file);
    bool get(const std::string& service, const std::string& sha, Lookup& out) const;
    void put(const std::string& service, const std::string& sha, const Lookup& l);
private:
    std::wstring file_;
    std::map<std::string, std::pair<long long, Lookup>> m_;
};

// Runs one clamscan process over a list of files. Several may run at once, each with its own work folder.
enum class ClamHit { Ok, Found, Partial, TimedOut, Error };     // Partial: over a size limit. TimedOut: may do better when the PC is less busy
struct ClamResult { bool ran = false; std::wstring problem; };
bool parseClamLine(const std::string& line, std::string& path, std::string& threat, ClamHit& hit);
// Runs a console program unseen and hands over its output line by line. Returns its exit code, -1 if it couldn't start. It ends with Vigil Hawk.
int runHidden(std::wstring cmd, const std::atomic<bool>& cancel, const std::function<void(const std::string&)>& onLine, DWORD* error = nullptr);
void clearFolder(const std::wstring& dir);      // deletes a folder: only for Vigil Hawk's own work folders
ClamResult runClam(const std::wstring& exe, const std::wstring& db, const std::wstring& workDir, const std::vector<std::wstring>& files, const std::atomic<bool>& cancel,
                   const std::function<void(const std::wstring&, const std::string&, ClamHit)>& onFile);
