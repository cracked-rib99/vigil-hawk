#pragma once
#include "util.h"
#include <atomic>
#include <mutex>
#include <thread>

struct UpdateState {
    bool running = false, ok = false, cancelled = false, changed = false;
    std::wstring step, result;
};
// Turns one line of freshclam output into something worth showing. Empty when there is nothing to say.
std::wstring updateStep(const std::string& line);
std::wstring updateProblem(const std::string& output);

// Downloads ClamAV signatures into Vigil Hawk's own folder. ClamAV's folder in Program Files needs an administrator.
class Updater {
public:
    ~Updater() { cancel(); if (th_.joinable()) th_.join(); }
    void start(const Config& cfg);
    void cancel() { cancel_ = true; }
    bool running() const { return running_; }
    UpdateState state() const { std::lock_guard l(m_); auto s = s_; s.running = running_; return s; }
private:
    void run(const Config& cfg);
    void step(const std::wstring& s) { std::lock_guard l(m_); s_.step = s; }
    mutable std::mutex m_;
    UpdateState s_;
    std::thread th_;
    std::atomic<bool> running_{false}, cancel_{false};
};
