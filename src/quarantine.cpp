#include "quarantine.h"
#include <bcrypt.h>
#include <algorithm>

static const char MAGIC[8] = {'V', 'I', 'G', 'I', 'L', 'Q', '1', 0};

static std::wstring why(const wchar_t* what, DWORD e = GetLastError()) {
    std::wstring s = what;
    if (e == ERROR_SHARING_VIOLATION) return s + L": the file is in use. Close the program and try again.";
    if (e == ERROR_ACCESS_DENIED) return s + L": access denied. Try running Vigil Hawk as administrator.";
    if (e == ERROR_DISK_FULL) return s + L": the disk is full.";
    if (e == ERROR_VIRUS_INFECTED || e == ERROR_VIRUS_DELETED) return s + L": Windows Security has already blocked it.";
    return s + L" (Windows error " + std::to_wstring(e) + L").";
}

// Copies in -> out (out may be null), scrambling or unscrambling. The XOR is its own inverse.
// plainSha receives the hash of the unscrambled content.
static bool transcode(HANDLE in, HANDLE out, bool scrambledInput, std::string& plainSha, unsigned long long& size) {
    std::vector<unsigned char> b(1 << 20);
    Sha256 sha;
    DWORD n = 0, w = 0;
    size = 0;
    for (;;) {
        if (!ReadFile(in, b.data(), (DWORD)b.size(), &n, nullptr)) return false;
        if (!n) break;
        if (!scrambledInput) sha.add(b.data(), n);
        for (DWORD i = 0; i < n; i++) b[i] ^= (unsigned char)(0xA7 + (size + i) * 31);
        if (scrambledInput) sha.add(b.data(), n);
        if (out && (!WriteFile(out, b.data(), n, &w, nullptr) || w != n)) return false;
        size += n;
    }
    plainSha = sha.hex();
    return !plainSha.empty();
}
static bool openStored(const std::wstring& p, Handle& h) {
    h.close();
    h.h = CreateFileW(longPath(p).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    char m[8]; DWORD n = 0;
    return h.ok() && ReadFile(h.h, m, 8, &n, nullptr) && n == 8 && !memcmp(m, MAGIC, 8);
}

std::vector<QuarantineItem> Quarantine::list() const {
    std::vector<QuarantineItem> r;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir_ + L"\\*.meta").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return r;
    do {
        auto v = split(readText(dir_ + L"\\" + fd.cFileName), '\n');
        if (v.size() < 6) continue;
        QuarantineItem q;
        q.id = fd.cFileName; q.id.resize(q.id.size() - 5);
        q.path = wide(v[0]); q.threat = wide(v[1]); q.source = wide(v[2]); q.sha = v[3]; q.date = wide(v[4]);
        q.size = strtoull(v[5].c_str(), nullptr, 10);
        if (exists(dir_ + L"\\" + q.id + L".vq")) r.push_back(q);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(r.begin(), r.end(), [](auto& a, auto& b) { return a.id > b.id; });
    return r;
}

std::wstring Quarantine::add(const std::wstring& path, const std::wstring& threat, const std::wstring& source) {
    wchar_t win[MAX_PATH]; GetWindowsDirectoryW(win, MAX_PATH);
    if (lower(path).rfind(lower(win) + L"\\", 0) == 0)
        return L"This file belongs to Windows. Removing it could stop the PC starting, so Vigil Hawk won't. Run a Windows Security scan instead.";
    DWORD at = GetFileAttributesW(longPath(path).c_str());
    if (at == INVALID_FILE_ATTRIBUTES) return why(L"Can't find the file");
    if (at & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) return L"This is a link or folder, not a file.";
    if (!makeDirs(dir_)) return why(L"Can't create the quarantine folder");

    unsigned long long rnd = 0;
    BCryptGenRandom(nullptr, (PUCHAR)&rnd, sizeof rnd, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    wchar_t id[48];
    swprintf_s(id, L"%08x%08x-%016llx", ft.dwHighDateTime, ft.dwLowDateTime, rnd);
    std::wstring store = dir_ + L"\\" + id + L".vq", meta = dir_ + L"\\" + id + L".meta";
    auto undo = [&](std::wstring msg) {
        DeleteFileW(longPath(store).c_str()); DeleteFileW(longPath(meta).c_str());
        return msg;
    };

    std::string sha, check;
    unsigned long long size = 0, size2 = 0;
    // Opened without write sharing, and deleted through the same handle, so the file
    // we stored is exactly the file we remove.
    Handle in(CreateFileW(longPath(path).c_str(), GENERIC_READ | DELETE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!in.ok()) return why(L"Can't open the file");
    {
        Handle out(CreateFileW(longPath(store).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr));
        DWORD n = 0;
        if (!out.ok()) return why(L"Can't write to quarantine");
        if (!WriteFile(out.h, MAGIC, 8, &n, nullptr) || !transcode(in.h, out.h, false, sha, size) || !FlushFileBuffers(out.h)) {
            auto m = why(L"Can't copy the file to quarantine");
            out.close();
            return undo(m);
        }
    }
    {
        Handle back;
        if (!openStored(store, back) || !transcode(back.h, nullptr, true, check, size2) || check != sha) {
            back.close();
            return undo(L"The quarantine copy didn't verify, so the original was left alone.");
        }
    }
    std::string m = utf8(path) + "\n" + oneLine(utf8(threat)) + "\n" + oneLine(utf8(source)) + "\n" + sha + "\n" + utf8(timeStamp()) + "\n" + std::to_string(size) + "\n";
    if (!writeText(meta, m)) return undo(why(L"Can't write the quarantine record"));

    if (at & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(longPath(path).c_str(), at & ~FILE_ATTRIBUTE_READONLY);
    FILE_DISPOSITION_INFO di{TRUE};
    if (!SetFileInformationByHandle(in.h, FileDispositionInfo, &di, sizeof di)) {
        auto e = why(L"Can't remove the original");
        if (at & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(longPath(path).c_str(), at);
        return undo(e);
    }
    return {};
}

std::wstring Quarantine::restore(const QuarantineItem& q) {
    std::wstring store = dir_ + L"\\" + q.id + L".vq";
    if (exists(q.path)) return L"A file already exists at the original location. Move it first.";
    Handle in;
    std::string sha;
    unsigned long long size = 0;
    if (!openStored(store, in) || !transcode(in.h, nullptr, true, sha, size) || sha != q.sha)
        return L"The quarantined copy is damaged, so it was not restored.";
    if (!makeDirs(parentDir(q.path))) return why(L"Can't recreate the original folder");
    if (!openStored(store, in)) return why(L"Can't read the quarantined copy");
    Handle out(CreateFileW(longPath(q.path).c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW, 0, nullptr));
    if (!out.ok()) return why(L"Can't write to the original location");
    if (!transcode(in.h, out.h, true, sha, size) || sha != q.sha || !FlushFileBuffers(out.h)) {
        auto e = why(L"Restore failed");
        FILE_DISPOSITION_INFO di{TRUE};
        SetFileInformationByHandle(out.h, FileDispositionInfo, &di, sizeof di);
        return e;
    }
    in.close();
    return remove(q);
}

std::wstring Quarantine::remove(const QuarantineItem& q) {
    if (!DeleteFileW(longPath(dir_ + L"\\" + q.id + L".vq").c_str())) return why(L"Can't delete the quarantined copy");
    DeleteFileW(longPath(dir_ + L"\\" + q.id + L".meta").c_str());
    return {};
}
