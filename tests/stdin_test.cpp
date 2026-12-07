// Stdin passphrase contract: trailing CR/LF and a leading UTF-8 BOM are
// stripped, so a passphrase piped by Windows PowerShell 5.1 (which prepends
// a BOM) matches one delivered by file redirection. Selected by argv[1] ==
// "stdin". Reads raw stdin bytes fed by the test runner.
#include <cstdio>
#include <cstring>
#include <string>

#include "shack/prompt.h"

int main(int argc, char** argv) {
    if (argc < 2 || std::strcmp(argv[1], "stdin") != 0) {
        std::fprintf(stderr, "usage: stdin_test stdin < input\n");
        return 2;
    }
    int failures = 0;
    auto check = [&](bool cond, const char* what) {
        if (cond) {
            std::printf("ok   - %s\n", what);
        } else {
            std::printf("FAIL - %s\n", what);
            ++failures;
        }
    };

    std::string got;
    const bool ok = shack::ReadStdinLine(got);
    check(ok, "read a line from stdin");
    // Input is "e2e-pass" possibly prefixed with EF BB BF and CRLF-terminated.
    check(got == "e2e-pass", "BOM and CRLF stripped to exact passphrase");
    check(got.size() == 8, "no stray leading/trailing bytes");

    std::printf(failures ? "%d FAILURE(S)\n" : "all checks passed\n", failures);
    return failures ? 1 : 0;
}
