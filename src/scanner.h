#pragma once
#include "threatdb.h"
#include "trust.h"
#include <mutex>
#include <set>
#include <thread>

struct Detection {
    std::wstring path, threat, source, detail;
    std::string sha;
    bool malicious = true;          // false = suspicious only
    std::wstring status;            // set once the user has acted on it
};
enum class Stage { Idle, Listing, Local, Clam, Online, Done };
struct ScanRoot { std::wstring path; int depth = 1000; bool active = false; };     // active: running now or starts with Windows

struct Snapshot {
    Stage stage = Stage::Idle;
    size_t total = 0, done = 0, unreadable = 0;
    size_t stageTotal = 0, stageDone = 0;
    size_t candidates = 0, onlineChecked = 0;
    int waitSeconds = 0;
    double seconds = 0;
    bool cancelled = false, clamUsed = false;
    size_t clamPartial = 0, clamRemembered = 0, clamErrors = 0;
    size_t threats = 0, trusted = 0;     // trusted: found something, but the user chose to trust the file
    std::wstring current;
    std::vector<std::wstring> notes;
};

// What the local checks learned about one file.
struct FileFacts {
    bool readable = false, blockedByDefender = false;
    bool program = false;
    bool trusted = false;           // valid signature from a well-known publisher
    std::wstring publisher;         // set for any valid signature
    int risk = 0;                   // > 0: worth an online lookup
    std::string sha;
    std::wstring threat, detail;
    bool malicious = false;
};
FileFacts examine(const std::wstring& path, const std::set<std::string>& badHashes);
bool hasValidSignature(const std::wstring& path, std::wstring* publisher = nullptr);
bool isWellKnownPublisher(const std::wstring& name);
std::string sha256Of(const void* data, size_t n);
bool isBuiltInBad(const std::string& sha);

std::vector<ScanRoot> quickRoots();
std::vector<ScanRoot> fullRoots();

struct HistoryEntry { std::wstring date, kind; size_t files = 0, threats = 0; };
std::vector<HistoryEntry> loadHistory(const std::wstring& dataDir);

class Scanner {
public:
    ~Scanner() { cancel(); if (th_.joinable()) th_.join(); }
    void start(std::wstring kind, std::vector<ScanRoot> roots, Config cfg);
    void cancel() { cancel_ = true; }
    void skipOnline() { skip_ = true; }
    bool running() const { return running_; }
    Snapshot snapshot();
    std::vector<Detection> detections();
    void setStatus(const std::wstring& path, const std::wstring& status);
    void setTrusted(const std::wstring& path, const std::string& sha, bool on);     // also marks copies of the same file
private:
    void run(std::wstring kind, std::vector<ScanRoot> roots, Config cfg);
    void add(Detection d);
    void note(const std::wstring& s);
    void online(const Config& cfg);
    void clam(const Config& cfg, const std::vector<std::wstring>& files, const std::vector<std::string>& shas, const std::set<std::wstring>& active);

    struct Candidate { std::string sha; int risk; std::vector<std::wstring> paths; };
    std::thread th_;
    std::atomic<bool> cancel_{false}, skip_{false}, running_{false};
    std::mutex m_;
    Snapshot s_;
    std::vector<Detection> det_;
    std::map<std::string, Candidate> cand_;
    TrustList trust_;               // loaded when a scan starts, read-only while it runs
    std::set<std::wstring> hidden_;
    ULONGLONG t0_ = 0;
};
