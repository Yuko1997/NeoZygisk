#include "status_content.hpp"
#include "test_util.hpp"

#include <filesystem>
#include <fstream>
#include <random>

int main() {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("status-test-" + std::to_string(std::random_device{}()));
    if (!std::filesystem::create_directory(dir)) return 1;
    const auto path = (dir / "status").string();
    const std::string expected(8193, 'a');
    auto matches = [&] { return status_content_matches(path.c_str(), expected); };
    auto write = [&](const std::string &value) {
        std::ofstream file(path, std::ios::binary);
        file << value;
        file.close();
        CHECK(file.good());
    };
    CHECK(!matches());
    write(expected);
    CHECK(matches());
    write("");
    CHECK(!matches());
    write(expected.substr(0, 4096));
    CHECK(!matches());
    auto altered = expected;
    altered[4096] = 'b';
    write(altered);
    CHECK(!matches());
    write(expected + "extra");
    CHECK(!matches());
    write(expected);
    CHECK(matches());
    std::filesystem::remove(path);
    std::filesystem::remove(dir);
    return g_failures != 0;
}
