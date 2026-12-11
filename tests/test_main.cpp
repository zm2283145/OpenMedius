#include <exception>
#include <iostream>
#include <string_view>

void test_online_server();
void test_online_player_auth();
void test_online_web_players();
void test_online_web_admin();

int main(int argc, char** argv) {
    bool web_only = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--web-only") web_only = true;
    }
    try {
        if (!web_only) {
            std::cout << "[OpenMedius] Running core Medius/SCE-RT server tests...\n";
            test_online_server();
        }
        std::cout << "[OpenMedius] Running player authentication tests...\n";
        test_online_player_auth();
        std::cout << "[OpenMedius] Running web player portal tests...\n";
        test_online_web_players();
        std::cout << "[OpenMedius] Running web admin & Discord studio tests...\n";
        test_online_web_admin();
        std::cout << "PASS: all OpenMedius tests passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        return 1;
    }
}
