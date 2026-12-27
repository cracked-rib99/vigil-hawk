#include "quarantine.h"
#include "scanner.h"
#include "signatures.h"
#include <algorithm>
#include <cstdio>
#include <shellapi.h>

static int fails = 0;
#define CHECK(x) do { bool ok_ = (x); printf("%s  %s\n", ok_ ? "pass" : "FAIL", #x); if (!ok_) fails++; } while (0)

static Snapshot scan(Scanner& s, const std::wstring& root, const Config& c) {
    s.start(L"Test", {{root}}, c);
    while (s.running()) Sleep(10);
    return s.snapshot();
}
static const Detection* find(const std::vector<Detection>& v, const wchar_t* name) {
    for (auto& d : v) if (fileName(d.path) == name) return &d;
    return nullptr;
}

int main(int argc, char** argv) {
    if (argc > 2 && !strcmp(argv[1], "--update")) {     // --update <data folder> [ms before stopping]: a real signature update
        Config c; c.load(wide(argv[2]));
        Updater u; u.start(c);
        std::wstring last; ULONGLONG t0 = GetTickCount64(), stop = argc > 3 ? atoi(argv[3]) : 0;
        while (u.running()) { Sleep(20); auto s = u.state().step; if (s != last) printf("  %s\n", utf8(last = s).c_str()); if (stop && GetTickCount64() - t0 > stop) u.cancel(); }
        auto s = u.state(); c.load(wide(argv[2]));
        printf("ok %d  stopped %d  %s\nin use: %s version %d, %d days old\n", s.ok, s.cancelled, utf8(s.result).c_str(), utf8(c.clamDb.dir).c_str(), c.clamDb.version, c.clamDb.daysOld());
        return !s.ok;
    }
    if (argc > 3 && !strcmp(argv[1], "--vt")) {         // --vt <data folder> <sha256>...: tries the saved key, never prints it
        if (!exists(wide(argv[2]) + L"\\vigil.ini")) { printf("no vigil.ini there\n"); return 1; }
        Config c; c.load(wide(argv[2]));
        printf("key: %s, length %zu   online: %d   clamav: %d\n", c.vtKey.empty() ? "missing" : "present", c.vtKey.size(), c.online, c.clamReady());
        if (c.vtKey.empty()) return 1;
        static const char* V[] = {"clean", "suspicious", "malicious", "unknown", "error"};
        for (int i = 3; i < argc; i++) {
            auto l = askVirusTotal(c.vtKey, argv[i]);
            printf("%.12s  http %d  %s  %s  %s\n", argv[i], l.http, V[(int)l.verdict], l.name.c_str(), l.detail.c_str());
        }
        return 0;
    }
    if (argc > 2 && !strcmp(argv[1], "--facts")) {      // shows how given files would be treated
        for (int i = 2; i < argc; i++) {
            auto f = examine(wide(argv[i]), {});
            printf("%s\n  publisher: %s  skipped online: %s  risk: %d\n", argv[i], utf8(f.publisher).c_str(), f.trusted ? "yes" : "no", f.risk);
        }
        return 0;
    }
    wchar_t tmp[MAX_PATH], lng[MAX_PATH]; GetTempPathW(MAX_PATH, tmp); GetLongPathNameW(tmp, lng, MAX_PATH);
    std::wstring base = std::wstring(lng) + L"vigil-test-" + std::to_wstring(GetCurrentProcessId());
    std::wstring data = base + L"\\data", files = base + L"\\files\\sub \x0103\x0219";
    makeDirs(data); makeDirs(files);

    // EICAR is assembled in memory only, so Windows Security isn't set off.
    std::string e = std::string("X5O!P%@AP[4\\PZX54(P^)7CC)7}$") + "EICAR-STANDARD-ANTIVIRUS-" + "TEST-FILE!$H+H*";
    CHECK(isBuiltInBad(sha256Of(e.data(), e.size())));
    CHECK(sha256Of("abc", 3) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    CHECK(parseVirusTotal(200, R"({"data":{"attributes":{"last_analysis_stats":{"malicious":61,"suspicious":0,"undetected":9,"harmless":0},"popular_threat_classification":{"suggested_threat_label":"trojan.a\u0062c"}}}})").name == "trojan.abc");
    CHECK(parseVirusTotal(200, R"({"data":{"attributes":{"last_analysis_stats":{"malicious":1,"undetected":70}}}})").verdict == Verdict::Suspicious);
    CHECK(parseVirusTotal(200, R"({"data":{"attributes":{"last_analysis_stats":{"malicious":0,"undetected":70}}}})").verdict == Verdict::Clean);
    CHECK(parseVirusTotal(200, R"({"data":{"attributes":{"last_analysis_stats":{"malicious":9,"undetected":60}}}})").verdict == Verdict::Suspicious);
    CHECK(parseVirusTotal(200, R"({"data":{"attributes":{"last_analysis_stats":{"malicious":10,"undetected":60}}}})").verdict == Verdict::Malicious);
    {   // Answers saved under the old, stricter rule are rated again when loaded.
        std::string now = std::to_string(time(nullptr));
        std::wstring cf = data + L"\\rerate.tsv";
        writeText(cf, "vt:a\t" + now + "\t2\tdropper.\t4 of 67 engines flagged it\nvt:b\t" + now + "\t2\tadware\t22 of 69 engines flagged it\nvt:c\t" + now + "\t3\t\t\nmb:a\t" + now + "\t2\tX\tListed\n");
        LookupCache lc; Lookup l; lc.load(cf);
        CHECK(lc.get("vt", "a", l) && l.verdict == Verdict::Suspicious);
        CHECK(lc.get("vt", "b", l) && l.verdict == Verdict::Malicious);
        CHECK(lc.get("vt", "c", l) && l.verdict == Verdict::Unknown);
        CHECK(lc.get("mb", "a", l) && l.verdict == Verdict::Malicious);
    }
    CHECK(parseVirusTotal(404, "{}").verdict == Verdict::Unknown);
    CHECK(parseVirusTotal(429, "").stop);
    CHECK(parseVirusTotal(200, "<html>").verdict == Verdict::Error);
    CHECK(parseMalwareBazaar(200, R"({"query_status":"ok","data":[{"signature":"AgentTesla"}]})").name == "AgentTesla");
    CHECK(parseMalwareBazaar(200, R"({"query_status":"ok","data":[{"signature":null}]})").verdict == Verdict::Malicious);
    CHECK(parseMalwareBazaar(200, R"({"query_status":"hash_not_found"})").verdict == Verdict::Unknown);
    Json j; CHECK(!Json::parse(std::string(5000, '['), j));

    std::string p, t; ClamHit er;
    CHECK(parseClamLine("C:\\a: b\\x.exe: Win.Test-1 FOUND", p, t, er) && p == "C:\\a: b\\x.exe" && t == "Win.Test-1");
    CHECK(parseClamLine("C:\\x.txt: OK", p, t, er) && t.empty() && er == ClamHit::Ok);
    CHECK(parseClamLine("C:\\x.zip: Heuristics.Limits.Exceeded.MaxScanTime FOUND", p, t, er) && er == ClamHit::TimedOut && t.empty());
    CHECK(parseClamLine("C:\\x.zip: Heuristics.Limits.Exceeded.MaxFileSize FOUND", p, t, er) && er == ClamHit::Partial);
    CHECK(!parseClamLine("C:\\x.zip: Virus(es) detected ERROR", p, t, er));
    CHECK(!parseClamLine("LibClamAV Warning: something", p, t, er));

    wchar_t self[MAX_PATH]; GetModuleFileNameW(nullptr, self, MAX_PATH);
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring pub;
    CHECK(hasValidSignature(std::wstring(sys) + L"\\notepad.exe", &pub) && isWellKnownPublisher(pub));
    CHECK(!hasValidSignature(self));
    CHECK(!isWellKnownPublisher(L"Work Product Inc.") && !isWellKnownPublisher(L"") && !isWellKnownPublisher(L"Microsoft Corporation Ltd"));
    CHECK(isWellKnownPublisher(L"Valve Corp.") && isWellKnownPublisher(L"Google LLC"));

    // A scan over harmless stand-ins
    std::string harmless = "harmless marker file for Vigil tests";
    writeText(files + L"\\listed.bin", harmless);
    writeText(files + L"\\plain.txt", "nothing here");
    writeText(files + L"\\holiday.pdf.bat", "@echo hello");
    CopyFileW(self, (files + L"\\photo.jpg").c_str(), FALSE);
    writeText(data + L"\\hashes.txt", sha256Of(harmless.data(), harmless.size()) + "  test entry\r\n");
    Config c; c.load(data);
    CHECK(exists(c.iniPath()) && c.vtPerScan == 20 && c.online && c.vtKey.empty());
    c.vtPerScan = 7; c.rayTracing = false; c.save(); c.load(data); CHECK(c.vtPerScan == 7 && !c.rayTracing);

    // Keys: encrypted on first read, still readable afterwards, and never lost when they can't be decrypted
    {
        auto saved = [&] { wchar_t b[2048]; GetPrivateProfileStringW(L"keys", L"virustotal", L"", b, 2048, c.iniPath().c_str()); return utf8(b); };
        WritePrivateProfileStringW(L"keys", L"virustotal", L"made-up-key-123", c.iniPath().c_str());
        c.load(data);
        CHECK(c.vtKey == "made-up-key-123" && !c.vtLocked && saved().rfind("locked:", 0) == 0);
        CHECK(saved().find("made-up") == std::string::npos);
        std::string first = saved(); c.load(data); c.save();
        CHECK(c.vtKey == "made-up-key-123" && saved() == first);
        WritePrivateProfileStringW(L"keys", L"virustotal", L"locked:0011", c.iniPath().c_str()); c.load(data);
        CHECK(c.vtKey.empty() && c.vtLocked && saved() == "locked:0011");
        CHECK(c.setKey(L"virustotal", " made-up-key-456-long-enough\r\n") && c.vtKey == "made-up-key-456-long-enough" && !c.vtLocked && saved().rfind("locked:", 0) == 0);
        CHECK(!c.setKey(L"virustotal", "short") && !c.setKey(L"virustotal", "") && !c.setKey(L"virustotal", "https://example.com/not/a/key") && c.vtKey == "made-up-key-456-long-enough");
        WritePrivateProfileStringW(L"keys", L"virustotal", L"", c.iniPath().c_str()); c.load(data);
        CHECK(c.vtKey.empty() && !c.vtLocked);
    }
    // Settings go beside the program unless that folder is read-only
    {
        CHECK(pickDataDir(base + L"\\app", L"other") == base + L"\\app\\data" && exists(base + L"\\app\\data"));
        writeText(base + L"\\blocked", "a file, so no folder can be made inside it");
        CHECK(pickDataDir(base + L"\\blocked", L"other") == L"other");
        CHECK(pickDataDir(base + L"\\blocked").find(L"\\Vigil Hawk") != std::wstring::npos);
    }
    // Signature folders
    {
        std::wstring a = base + L"\\ClamAV\\database", own = c.ownDb();
        makeDirs(a); makeDirs(own);
        writeText(base + L"\\ClamAV\\clamscan.exe", "x");
        WritePrivateProfileStringW(L"engine", L"clamscan", (base + L"\\ClamAV\\clamscan.exe").c_str(), c.iniPath().c_str());
        writeText(a + L"\\main.cvd", "x"); c.load(data);
        CHECK(!c.clamReady());                              // incomplete
        writeText(a + L"\\daily.cvd", "ClamAV-VDB:26 Dec 2020 06-27 +0000:100:3:90:x:y"); c.load(data);
        CHECK(c.clamReady() && c.clamOld() && c.clamDb.dir == a && c.clamDb.version == 100 && c.clamDb.date == L"26 Dec 2020" && c.clamDb.built == 1608940800);
        writeText(own + L"\\main.cvd", "x"); writeText(own + L"\\daily.cvd", "ClamAV-VDB:27 Dec 2020 06-27 +0000:101:3:90:x:y"); c.load(data);
        CHECK(c.clamDb.dir == own && c.clamDb.version == 101);
        writeText(own + L"\\daily.cld", "ClamAV-VDB:01 Jan 2099 06-27 +0000:102:3:90:x:y"); c.load(data);
        CHECK(c.clamDb.version == 102 && !c.clamOld());
        writeText(a + L"\\daily.cvd", "ClamAV-VDB:28 Dec 2020 06-27 +0000:103:3:90:x:y"); c.load(data);
        CHECK(c.clamDb.dir == a && c.clamDb.version == 103);
        writeText(own + L"\\daily.cld", "damaged"); CHECK(readClamDb(own).version == 101 && readClamDb(base).version == 0);
        CHECK(updateStep("Time:    0.2s, ETA:    0.0s [========>]    1.2MiB/1.5MiB") == L"Downloading  1.2MiB/1.5MiB" && updateStep("hello").empty());
        CHECK(!updateProblem("ERROR: Can't download daily.cvd").empty() && updateProblem("fine").empty());
        WritePrivateProfileStringW(L"engine", L"clamscan", L"", c.iniPath().c_str()); clearFolder(own); c.load(data);
    }
    c.clamPath.clear();
    Scanner s;
    auto r = scan(s, base + L"\\files", c);
    auto d = s.detections();
    CHECK(r.stage == Stage::Done && r.done == 4 && r.unreadable == 0);
    CHECK(d.size() == 3);
    CHECK(find(d, L"listed.bin") && find(d, L"listed.bin")->malicious);
    CHECK(find(d, L"photo.jpg") && !find(d, L"photo.jpg")->malicious);
    CHECK(find(d, L"holiday.pdf.bat") != nullptr);
    CHECK(!find(d, L"plain.txt"));
    CHECK(r.candidates == 2);

    // Stand-in for clamscan: prints what the real one prints
    writeText(base + L"\\clamscan.cmd", "@echo off\r\necho C:\\x\\fake.exe: Win.Fake-1 FOUND\r\necho C:\\x\\ok.txt: OK\r\nexit /b 1\r\n");
    c.clamPath = base + L"\\clamscan.cmd"; c.clamHasDb = true;
    r = scan(s, base + L"\\files", c); d = s.detections();
    CHECK(r.clamUsed && find(d, L"fake.exe") && find(d, L"fake.exe")->source == L"ClamAV");

    // Trusted files: hidden by content, back when changed or when a suspicious one turns into a known threat
    {
        c.clamPath.clear(); c.clamHasDb = false;
        std::wstring dbl = files + L"\\holiday.pdf.bat", bad = files + L"\\listed.bin";
        std::string h1 = hashFile(dbl), h2 = hashFile(bad);
        CHECK(h1 == sha256Of("@echo hello", 11) && hashFile(files + L"\\missing").empty());
        TrustList tl; tl.load(data);
        CHECK(tl.empty() && tl.add({h1, timeStamp(), dbl, L"Test\treason", false}) && tl.add({h2, timeStamp(), bad, L"x", false}));
        CHECK(tl.add(TrustEntry{}) && tl.size() == 2);
        TrustList u; u.load(data);
        CHECK(u.size() == 2 && u.hides(h1, false) && !u.hides(h1, true) && !u.hides("", false));
        auto ul = u.list();
        CHECK(std::any_of(ul.begin(), ul.end(), [&](auto& x) { return x.path == dbl; }));
        Scanner s2; auto r2 = scan(s2, base + L"\\files", c); auto d2 = s2.detections();
        CHECK(!find(d2, L"holiday.pdf.bat") && r2.trusted == 1);
        CHECK(find(d2, L"listed.bin") && find(d2, L"photo.jpg"));       // a known threat isn't hidden by a lesser trust
        CHECK(u.add({h2, timeStamp(), bad, L"x", true}));
        writeText(dbl, "@echo changed");
        r2 = scan(s2, base + L"\\files", c); d2 = s2.detections();
        CHECK(find(d2, L"holiday.pdf.bat") && !find(d2, L"listed.bin") && r2.trusted == 1);
        // ClamAV hits are matched by content too
        writeText(base + L"\\clamscan.cmd", "@echo off\r\nchcp 65001 >nul\r\necho " + utf8(bad) + ": Win.Fake-1 FOUND\r\nexit /b 1\r\n");
        c.clamPath = base + L"\\clamscan.cmd"; c.clamHasDb = true;
        r2 = scan(s2, base + L"\\files", c); d2 = s2.detections();
        CHECK(r2.clamUsed && !find(d2, L"listed.bin") && r2.trusted == 1);
        CHECK(u.remove(h2) && u.remove(h1) && u.empty());
        r2 = scan(s2, base + L"\\files", c); d2 = s2.detections();
        CHECK(find(d2, L"listed.bin") && find(d2, L"listed.bin")->source == L"Built-in + ClamAV" && r2.trusted == 0);
        s2.setTrusted(L"", h2, true); d2 = s2.detections();
        CHECK(find(d2, L"listed.bin")->status == L"Trusted" && find(d2, L"photo.jpg")->status.empty());
    }

    // Quarantine round trip
    Quarantine q(data + L"\\quarantine");
    std::wstring victim = files + L"\\listed.bin";
    SetFileAttributesW(victim.c_str(), FILE_ATTRIBUTE_READONLY);
    CHECK(q.add(victim, L"Test", L"Built-in").empty());
    CHECK(!exists(victim));
    auto l = q.list();
    CHECK(l.size() == 1 && l[0].path == victim && l[0].size == harmless.size());
    CHECK(readText(data + L"\\quarantine\\" + l[0].id + L".vq").find("harmless") == std::string::npos);
    writeText(victim, "someone else's file");
    CHECK(!q.restore(l[0]).empty() && readText(victim) == "someone else's file");
    DeleteFileW(victim.c_str());
    CHECK(q.restore(l[0]).empty() && readText(victim) == harmless && q.list().empty());
    {
        Handle lock(CreateFileW(victim.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr));
        CHECK(!q.add(victim, L"Test", L"x").empty() && q.list().empty());
    }
    CHECK(exists(victim));
    CHECK(q.add(victim, L"Test", L"x").empty() && q.remove(q.list()[0]).empty() && q.list().empty());
    CHECK(!q.add(std::wstring(sys) + L"\\notepad.exe", L"x", L"x").empty());
    CHECK(loadHistory(data).size() == 6);

    if (argc > 1 && !strcmp(argv[1], "--net")) {    // a made-up key must be refused, proving the service is reached
        std::string h = sha256Of(e.data(), e.size());
        auto v = askVirusTotal("0000", h); printf("VirusTotal: http %d, %s\n", v.http, v.detail.c_str());
        auto m = askMalwareBazaar("0000", h); printf("MalwareBazaar: http %d, %s\n", m.http, m.detail.c_str());
        CHECK(v.http == 401 && v.stop); CHECK((m.http == 401 || m.http == 403) && m.stop);
    }
    std::wstring from = base; from += L'\0'; from += L'\0';
    SHFILEOPSTRUCTW op{}; op.wFunc = FO_DELETE; op.pFrom = from.c_str(); op.fFlags = FOF_NO_UI;
    SHFileOperationW(&op);
    printf(fails ? "\n%d FAILED\n" : "\nAll passed\n", fails);
    return fails != 0;
}
