#pragma once
#include "util.h"
#include <map>

// Files the user has chosen to trust, recognised by content (SHA-256), so a changed file is reported again.
struct TrustEntry {
    std::string sha;
    std::wstring date, path, reason;    // reason: what it had been flagged as
    bool evenThreat = false;            // false: trusted while only suspicious, so shown again if it becomes a known threat
};
class TrustList {
public:
    void load(const std::wstring& dataDir);
    bool add(TrustEntry e);             // these three return false when the list couldn't be saved
    bool add(std::vector<TrustEntry> v);
    bool remove(const std::string& sha);
    bool hides(const std::string& sha, bool malicious) const;
    bool empty() const { return m_.empty(); }
    size_t size() const { return m_.size(); }
    std::vector<TrustEntry> list() const;       // newest first
private:
    bool save(const std::map<std::string, TrustEntry>& m);
    std::wstring file_;
    std::map<std::string, TrustEntry> m_;
};
std::string hashFile(const std::wstring& path);     // empty if the file can't be read
