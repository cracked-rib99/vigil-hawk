#pragma once
#include "util.h"

struct QuarantineItem {
    std::wstring id, path, threat, source, date;
    std::string sha;
    unsigned long long size = 0;
};

// Files are stored scrambled so they cannot run and do not trip other scanners.
class Quarantine {
public:
    explicit Quarantine(std::wstring dir) : dir_(std::move(dir)) {}
    std::vector<QuarantineItem> list() const;
    // Each returns an empty string on success, else a message for the user.
    std::wstring add(const std::wstring& path, const std::wstring& threat, const std::wstring& source);
    std::wstring restore(const QuarantineItem& item);
    std::wstring remove(const QuarantineItem& item);
private:
    std::wstring dir_;
};
