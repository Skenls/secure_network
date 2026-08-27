#include <iostream>
#include <unordered_map>
#include <vector>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sodium.h>

#pragma pack(push, 1)
// Регистрационный пакет
struct RegisterPacket {
    uint32_t room_id;
    uint8_t peer_slot;
    uint8_t is_register; // 0xFF
    uint8_t sign_pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t signature[crypto_sign_BYTES];
};

// Заголовок обычного сетевого кадра
struct PacketHeader {
    uint32_t room_id;
    uint8_t peer_slot;
    uint8_t nonce[crypto_box_NONCEBYTES];
    uint8_t signature[crypto_sign_BYTES];
};
#pragma pack(pop)

constexpr size_t SIGNED_HEADER_DATA_SIZE = sizeof(uint32_t) + sizeof(uint8_t) + crypto_box_NONCEBYTES; // 29 байт

struct PeerState {
    sockaddr_in addr{};
    uint8_t sign_pk[crypto_sign_PUBLICKEYBYTES]{};
    bool registered = false;
};

struct Room {
    PeerState peer1;
    PeerState peer2;
};

int main(int argc, char* argv[]) {
    if (sodium_init() < 0) return 1;

    uint16_t port = 8080;
    if (argc == 2) port = static_cast<uint16_t>(std::stoi(argv[1]));

    int sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock_fd < 0) return 1;

    sockaddr_in server_addr{};
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(port);

    if (bind(sock_fd, reinterpret_cast<sockaddr*>(&server_addr), sizeof(server_addr)) < 0) {
        close(sock_fd);
        return 1;
    }

    std::cout << "[*] Authenticated Anti-Hijack Relay running on port " << port << "...\n";

    std::unordered_map<uint32_t, Room> rooms;
    std::vector<uint8_t> buffer(65535);

    while (true) {
        sockaddr_in client_addr{};
        socklen_t addr_len = sizeof(client_addr);

        ssize_t bytes = recvfrom(sock_fd, buffer.data(), buffer.size(), 0,
                                 reinterpret_cast<sockaddr*>(&client_addr), &addr_len);

        if (bytes < static_cast<ssize_t>(sizeof(PacketHeader))) continue;

        uint32_t room_id;
        std::memcpy(&room_id, buffer.data(), sizeof(uint32_t));
        uint8_t sender_slot = buffer[sizeof(uint32_t)];

        if (sender_slot != 1 && sender_slot != 2) continue;

        Room& room = rooms[room_id];
        PeerState& sender_state = (sender_slot == 1) ? room.peer1 : room.peer2;
        PeerState& receiver_state = (sender_slot == 1) ? room.peer2 : room.peer1;

        // 1. Обработка регистрации слота
        if (static_cast<size_t>(bytes) == sizeof(RegisterPacket)) {
            const auto* reg = reinterpret_cast<const RegisterPacket*>(buffer.data());
            if (reg->is_register == 0xFF) {
                // Верифицируем подпись регистрационного пакета
                size_t reg_signed_len = sizeof(uint32_t) + sizeof(uint8_t) + sizeof(uint8_t) + crypto_sign_PUBLICKEYBYTES;
                if (crypto_sign_verify_detached(reg->signature, buffer.data(), reg_signed_len, reg->sign_pk) == 0) {
                    if (!sender_state.registered || std::memcmp(sender_state.sign_pk, reg->sign_pk, crypto_sign_PUBLICKEYBYTES) == 0) {
                        sender_state.addr = client_addr;
                        std::memcpy(sender_state.sign_pk, reg->sign_pk, crypto_sign_PUBLICKEYBYTES);
                        sender_state.registered = true;
                        std::cout << "[+] Room #" << room_id << ": Slot " << int(sender_slot) << " authenticated & mapped.\n";
                    }
                }
                continue;
            }
        }

        // 2. Обработка регулярного пакета данных
        if (!sender_state.registered) continue; // Неавторизованный слот

        const auto* hdr = reinterpret_cast<const PacketHeader*>(buffer.data());

        // Верифицируем цифровую подпись открытого заголовка (Room ID + Slot + Nonce)
        if (crypto_sign_verify_detached(hdr->signature, buffer.data(), SIGNED_HEADER_DATA_SIZE, sender_state.sign_pk) != 0) {
            std::cerr << "[-] FORGED HEADER DETECTED on Slot " << int(sender_slot) << "! Packet dropped.\n";
            continue; // Подпись не сошлась — попытка угона или подделки
        }

        // Обновляем актуальный сетевой адрес доверенного клиента
        sender_state.addr = client_addr;

        // Пересылаем проверенный пакет собеседнику
        if (receiver_state.registered) {
            sendto(sock_fd, buffer.data(), bytes, 0,
                   reinterpret_cast<sockaddr*>(&receiver_state.addr), sizeof(receiver_state.addr));
        }
    }

    close(sock_fd);
    return 0;
}