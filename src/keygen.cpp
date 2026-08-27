#include <iostream>
#include <fstream>
#include <sodium.h>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

int main() {
    if (sodium_init() < 0) return 1;

    // 1. Генерация ключей сквозного шифрования (X25519)
    unsigned char box_pk[crypto_box_PUBLICKEYBYTES];
    unsigned char box_sk[crypto_box_SECRETKEYBYTES];
    crypto_box_keypair(box_pk, box_sk);

    // 2. Генерация ключей аутентификации заголовков на релее (Ed25519)
    unsigned char sign_pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char sign_sk[crypto_sign_SECRETKEYBYTES];
    crypto_sign_keypair(sign_pk, sign_sk);

    char box_pk_hex[crypto_box_PUBLICKEYBYTES * 2 + 1];
    char box_sk_hex[crypto_box_SECRETKEYBYTES * 2 + 1];
    char sign_pk_hex[crypto_sign_PUBLICKEYBYTES * 2 + 1];
    char sign_sk_hex[crypto_sign_SECRETKEYBYTES * 2 + 1];

    sodium_bin2hex(box_pk_hex, sizeof(box_pk_hex), box_pk, sizeof(box_pk));
    sodium_bin2hex(box_sk_hex, sizeof(box_sk_hex), box_sk, sizeof(box_sk));
    sodium_bin2hex(sign_pk_hex, sizeof(sign_pk_hex), sign_pk, sizeof(sign_pk));
    sodium_bin2hex(sign_sk_hex, sizeof(sign_sk_hex), sign_sk, sizeof(sign_sk));

    json cfg;
    std::ifstream in("config.json");
    if (in.is_open()) {
        try { in >> cfg; } catch (...) {}
        in.close();
    }

    if (!cfg.contains("relay_ip")) cfg["relay_ip"] = "127.0.0.1";
    if (!cfg.contains("relay_port")) cfg["relay_port"] = 8080;
    if (!cfg.contains("room_id")) cfg["room_id"] = 777;
    if (!cfg.contains("peer_slot")) cfg["peer_slot"] = 1;
    if (!cfg.contains("peer_public_key")) cfg["peer_public_key"] = "PASTE_PEER_PUBLIC_KEY_HERE";

    // Обновляем приватные и публичные ключи текущего клиента
    cfg["my_private_key"] = std::string(box_sk_hex);
    cfg["my_sign_private_key"] = std::string(sign_sk_hex);
    cfg["my_sign_public_key"] = std::string(sign_pk_hex);

    std::ofstream out("config.json");
    out << cfg.dump(4);
    out.close();

    std::cout << "====================================================\n";
    std::cout << "          KEYPAIRS GENERATED SUCCESSFULLY           \n";
    std::cout << "====================================================\n";
    std::cout << "[+] Updated 'config.json' with Box & Sign keys\n";
    std::cout << "[+] YOUR PEER ENCRYPTION KEY (Share with peer):\n\n";
    std::cout << "    " << box_pk_hex << "\n\n";
    std::cout << "====================================================\n";

    return 0;
}