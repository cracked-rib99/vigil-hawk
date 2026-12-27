#pragma once
#include <windows.h>
#include <string>
#include <vector>

std::string utf8(const std::wstring& s);
std::wstring wide(const std::string& s);
std::wstring lower(std::wstring s);
std::wstring longPath(const std::wstring& p);      // adds \\?\ so paths over 260 chars work
std::wstring fileName(const std::wstring& p);
std::wstring parentDir(const std::wstring& p);
std::wstring extension(const std::wstring& p);     // lower case, with the dot
std::string oneLine(std::string s);                // strips control characters
std::string readText(const std::wstring& path);
bool writeText(const std::wstring& path, const std::string& text, bool append = false);
bool makeDirs(const std::wstring& path);
bool exists(const std::wstring& path);
std::wstring timeStamp();
std::vector<std::string> split(const std::string& s, char sep);

struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    Handle() = default;
    explicit Handle(HANDLE v) : h(v) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { close(); }
    void close() { if (ok()) CloseHandle(h); h = INVALID_HANDLE_VALUE; }
    bool ok() const { return h && h != INVALID_HANDLE_VALUE; }
};

class Sha256 {
public:
    Sha256();
    ~Sha256();
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    void add(const void* data, size_t n);
    std::string hex();
private:
    void* h_ = nullptr;
    bool ok_ = false;
};

// Locks a secret to this Windows account, so the text is useless to anyone else. Empty on failure.
std::string lockSecret(const std::string& plain);
bool unlockSecret(const std::string& locked, std::string& plain);

// Where settings live: beside the program, or in the user's own profile when that folder is read-only.
std::wstring pickDataDir(const std::wstring& programDir, const std::wstring& fallback = L"");

struct ClamDb {                 // a folder of ClamAV signatures; version 0 when it is missing or incomplete
    std::wstring dir, date;     // date like "26 Dec 2026"
    int version = 0;
    long long built = 0;
    int daysOld() const;
};
ClamDb readClamDb(const std::wstring& dir);

struct Config {
    std::wstring dataDir;
    std::string vtKey, mbKey;
    std::wstring clamPath;      // resolved path to clamscan.exe, empty when absent
    ClamDb clamDb;              // the signatures in use
    bool clamHasDb = false;
    bool vtLocked = false, mbLocked = false;    // a saved key belongs to another Windows account
    bool online = true, sound = true, scanlines = true, rayTracing = true;
    int vtPerScan = 20;

    std::wstring iniPath() const { return dataDir + L"\\vigil.ini"; }
    std::wstring ownDb() const { return dataDir + L"\\signatures"; }
    std::wstring freshclam() const { return parentDir(clamPath) + L"\\freshclam.exe"; }
    bool clamOld() const { return clamReady() && clamDb.version && clamDb.daysOld() > 7; }
    void load(const std::wstring& dir);
    void save() const;
    bool setKey(const wchar_t* name, const std::string& key);     // false when it doesn't look like a key or can't be saved
    bool clamReady() const { return !clamPath.empty() && clamHasDb; }
};
