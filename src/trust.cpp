#include "trust.h"
#include <algorithm>

static bool isSha(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
void TrustList::load(const std::wstring& dir) {
    file_ = dir + L"\\trusted.tsv";
    m_.clear();
    for (auto& l : split(readText(file_), '\n')) {
        auto v = split(l, '\t');
        if (v.size() < 5 || !isSha(v[0])) continue;
        m_[v[0]] = {v[0], wide(v[2]), wide(v[4]), wide(v[3]), v[1] == "T"};
    }
}
bool TrustList::save(const std::map<std::string, TrustEntry>& m) {
    std::string all;
    for (auto& [k, e] : m) all += k + (e.evenThreat ? "\tT\t" : "\tS\t") + utf8(e.date) + "\t" + oneLine(utf8(e.reason)) + "\t" + utf8(e.path) + "\n";
    // Written beside the old list first, so a failed write can't lose it.
    std::wstring tmp = file_ + L".new";
    if (!writeText(tmp, all) || !MoveFileExW(longPath(tmp).c_str(), longPath(file_).c_str(), MOVEFILE_REPLACE_EXISTING)) { DeleteFileW(longPath(tmp).c_str()); return false; }
    m_ = m;
    return true;
}
bool TrustList::add(TrustEntry e) { return add(std::vector<TrustEntry>{std::move(e)}); }
bool TrustList::add(std::vector<TrustEntry> v) {
    auto m = m_;
    for (auto& e : v) if (isSha(e.sha)) { bool t = e.evenThreat || (m.count(e.sha) && m[e.sha].evenThreat); auto k = e.sha; m[k] = std::move(e); m[k].evenThreat = t; }
    return save(m);
}
bool TrustList::remove(const std::string& sha) { auto m = m_; m.erase(sha); return save(m); }
bool TrustList::hides(const std::string& sha, bool malicious) const {
    auto i = m_.find(sha);
    return i != m_.end() && (i->second.evenThreat || !malicious);
}
std::vector<TrustEntry> TrustList::list() const {
    std::vector<TrustEntry> r;
    for (auto& [k, e] : m_) r.push_back(e);
    std::stable_sort(r.begin(), r.end(), [](auto& a, auto& b) { return a.date > b.date; });
    return r;
}
std::string hashFile(const std::wstring& path) {
    Handle f(CreateFileW(longPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!f.ok()) return {};
    std::vector<char> b(1 << 20);
    Sha256 s;
    for (DWORD n;;) {
        if (!ReadFile(f.h, b.data(), (DWORD)b.size(), &n, nullptr)) return {};
        if (!n) return s.hex();
        s.add(b.data(), n);
    }
}
