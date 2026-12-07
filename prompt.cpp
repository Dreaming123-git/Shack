#include "shack/prompt.h"

#include <cstdio>
#include <iostream>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <sodium.h>

namespace shack {

namespace {

// Some shells (Windows PowerShell 5.1) prepend a UTF-8 BOM to bytes piped
// into a native command's stdin. Strip a leading BOM so the passphrase is
// the same whether it arrives via pipe or file redirection.
void StripUtf8Bom(std::string& s) {
    if (s.size() >= 3 && static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        s.erase(0, 3);
    }
}

}  // namespace

bool ReadHiddenLine(const char* promptText, std::string& out) {
    out.clear();
    const HANDLE con = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, 0, nullptr);
    if (con == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD mode = 0;
    if (!GetConsoleMode(con, &mode)) {
        CloseHandle(con);
        return false;
    }
    std::fputs(promptText, stderr);
    std::fflush(stderr);
    // Keep line input and processed input; drop echo.
    SetConsoleMode(con, (mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) &
                            ~ENABLE_ECHO_INPUT);
    std::string line;
    const bool ok = static_cast<bool>(std::getline(std::cin, line));
    SetConsoleMode(con, mode);
    CloseHandle(con);
    std::fputc('\n', stderr);
    std::fflush(stderr);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
        line.pop_back();
    }
    StripUtf8Bom(line);
    out = std::move(line);
    return ok;
}

bool ReadStdinLine(std::string& out) {
    out.clear();
    std::string line;
    const bool ok = static_cast<bool>(std::getline(std::cin, line));
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
        line.pop_back();
    }
    StripUtf8Bom(line);
    out = std::move(line);
    return ok;
}

void Wipe(std::string& s) {
    if (!s.empty()) {
        sodium_memzero(s.data(), s.size());
    }
    s.clear();
}

}  // namespace shack
