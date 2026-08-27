#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <filesystem>
#include <chrono>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <cstring>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sodium.h>
#include <nlohmann/json.hpp>

using json = nlohmann::json;
namespace fs = std::filesystem;

constexpr size_t FIXED_PAYLOAD_SIZE = 1024; // Строгий размер данных (Padding)
constexpr std::chrono::seconds ASSEMBLY_TTL(30); // Время жизни несобранного сообщения
constexpr int MAX_RETRIES = 5;
constexpr auto RETRY_TIMEOUT = std::chrono::milliseconds(250);

#pragma pack(push, 1)
struct RegisterPacket {
    uint32_t room_id;
    uint8_t peer_slot;
    uint8_t is_register = 0xFF;
    uint8_t sign_pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t signature[crypto_sign_BYTES];
};

struct PacketHeader {
    uint32_t room_id;
    uint8_t peer_slot;
    uint8_t nonce[crypto_box_NONCEBYTES];
    uint8_t signature[crypto_sign_BYTES];
};

enum PayloadType : uint8_t {
    TYPE_TEXT = 1,
    TYPE_FILE = 2,
    TYPE_ACK  = 3
};

struct ChunkHeader {
    uint64_t packet_counter;
    uint32_t msg_id;
    uint16_t chunk_index;
    uint16_t total_chunks;
    uint8_t  payload_type; // 1 = Text, 2 = File, 3 = ACK
    uint32_t chunk_len;    // Реальный размер данных до паддинга
};

struct AckPayload {
    uint32_t msg_id;
    uint16_t chunk_index;
};

struct FileMetaHeader {
    char filename[256];
    uint8_t verify_integrity;
    uint8_t file_hash[crypto_generichash_BYTES];
};
#pragma pack(pop)

constexpr size_t SIGNED_HEADER_DATA_SIZE = sizeof(uint32_t) + sizeof(uint8_t) + crypto_box_NONCEBYTES;
constexpr size_t PLAIN_CHUNK_CONTAINER_SIZE = sizeof(ChunkHeader) + FIXED_PAYLOAD_SIZE;
constexpr size_t FULL_PACKET_SIZE = sizeof(PacketHeader) + crypto_box_MACBYTES + PLAIN_CHUNK_CONTAINER_SIZE;

// 1. Фильтр Replay Attack со скользящим окном (WireGuard/IPsec Sliding Window)
class SlidingWindowFilter {
private:
    uint64_t last_seq = 0;
    uint64_t bitmap = 0; // Битовая маска на 64 последних пакета
    std::mutex mtx;

public:
    bool validate_and_update(uint64_t seq) {
        std::lock_guard<std::mutex> lock(mtx);
        if (seq == 0) return false;

        if (last_seq == 0) {
            last_seq = seq;
            bitmap = 1ULL;
            return true;
        }

        if (seq > last_seq) {
            uint64_t diff = seq - last_seq;
            if (diff < 64) {
                bitmap <<= diff;
                bitmap |= 1ULL;
            } else {
                bitmap = 1ULL;
            }
            last_seq = seq;
            return true;
        }

        uint64_t diff = last_seq - seq;
        if (diff >= 64) {
            return false; // Пакет слишком старый (вне окна)
        }

        if (bitmap & (1ULL << diff)) {
            return false; // Дубликат (уже был обработан)
        }

        bitmap |= (1ULL << diff);
        return true;
    }
};

// 2. Трекер подтверждений (ACK Tracker)
struct AckManager {
    std::mutex mtx;
    std::condition_variable cv;
    std::unordered_map<uint32_t, std::unordered_set<uint16_t>> acked_chunks;

    void record_ack(uint32_t msg_id, uint16_t chunk_idx) {
        std::lock_guard<std::mutex> lock(mtx);
        acked_chunks[msg_id].insert(chunk_idx);
        cv.notify_all();
    }

    bool is_acked(uint32_t msg_id, uint16_t chunk_idx) {
        std::lock_guard<std::mutex> lock(mtx);
        auto it = acked_chunks.find(msg_id);
        return it != acked_chunks.end() && it->second.contains(chunk_idx);
    }

    void cleanup(uint32_t msg_id) {
        std::lock_guard<std::mutex> lock(mtx);
        acked_chunks.erase(msg_id);
    }
} g_ack_manager;

struct ReassemblyBuffer {
    uint16_t total_chunks = 0;
    uint16_t received_count = 0;
    uint8_t payload_type = 1;
    std::vector<std::vector<uint8_t>> chunks;
    std::chrono::steady_clock::time_point last_updated;
};

// Низкоуровневая отправка единичного кадра (всегда строго FULL_PACKET_SIZE)
void send_raw_frame(int sock_fd, const sockaddr_in& relay_addr, uint32_t room_id,
                    uint8_t my_slot, const unsigned char* shared_key, const unsigned char* sign_sk,
                    const ChunkHeader& chunk_hdr, const uint8_t* raw_data, size_t data_len) {

    std::vector<uint8_t> plain_chunk(PLAIN_CHUNK_CONTAINER_SIZE);
    std::memcpy(plain_chunk.data(), &chunk_hdr, sizeof(ChunkHeader));

    // 4. Трафик-паддинг: копируем данные и заполняем остаток случайным шумом
    if (data_len > 0) {
        std::memcpy(plain_chunk.data() + sizeof(ChunkHeader), raw_data, data_len);
    }
    if (data_len < FIXED_PAYLOAD_SIZE) {
        randombytes_buf(plain_chunk.data() + sizeof(ChunkHeader) + data_len, FIXED_PAYLOAD_SIZE - data_len);
    }

    std::vector<uint8_t> packet(FULL_PACKET_SIZE);
    auto* pkt_hdr = reinterpret_cast<PacketHeader*>(packet.data());
    pkt_hdr->room_id = room_id;
    pkt_hdr->peer_slot = my_slot;
    randombytes_buf(pkt_hdr->nonce, crypto_box_NONCEBYTES);

    crypto_sign_detached(pkt_hdr->signature, nullptr, packet.data(), SIGNED_HEADER_DATA_SIZE, sign_sk);

    unsigned char* ciphertext = packet.data() + sizeof(PacketHeader);
    crypto_box_easy_afternm(
        ciphertext,
        plain_chunk.data(),
        plain_chunk.size(),
        pkt_hdr->nonce,
        shared_key
    );

    sendto(sock_fd, packet.data(), packet.size(), 0,
           reinterpret_cast<const sockaddr*>(&relay_addr), sizeof(relay_addr));
}

void receiver_thread(int sock_fd, sockaddr_in relay_addr, uint32_t room_id,
                     uint8_t my_slot, const unsigned char* shared_key,
                     const unsigned char* sign_sk, std::atomic<uint64_t>& tx_counter) {

    std::vector<uint8_t> buffer(65535);
    SlidingWindowFilter window_filter;
    std::unordered_map<uint32_t, ReassemblyBuffer> incoming_messages;

    fs::create_directories("downloads");

    while (true) {
        ssize_t bytes = recvfrom(sock_fd, buffer.data(), buffer.size(), 0, nullptr, nullptr);
        if (bytes <= 0) break;

        if (static_cast<size_t>(bytes) != FULL_PACKET_SIZE) continue;

        const auto* pkt_hdr = reinterpret_cast<const PacketHeader*>(buffer.data());
        const unsigned char* ciphertext = buffer.data() + sizeof(PacketHeader);
        size_t ciphertext_len = bytes - sizeof(PacketHeader);

        std::vector<uint8_t> decrypted(ciphertext_len - crypto_box_MACBYTES);

        if (crypto_box_open_easy_afternm(
                decrypted.data(),
                ciphertext,
                ciphertext_len,
                pkt_hdr->nonce,
                shared_key) != 0) {
            continue;
        }

        ChunkHeader chunk_hdr{};
        std::memcpy(&chunk_hdr, decrypted.data(), sizeof(ChunkHeader));

        // 1. Проверка через скользящее окно (Out-of-Order поддержка)
        if (!window_filter.validate_and_update(chunk_hdr.packet_counter)) {
            continue;
        }

        // Обработка входящего подтверждения доставки (ACK)
        if (chunk_hdr.payload_type == TYPE_ACK) {
            if (chunk_hdr.chunk_len == sizeof(AckPayload)) {
                AckPayload ack{};
                std::memcpy(&ack, decrypted.data() + sizeof(ChunkHeader), sizeof(AckPayload));
                g_ack_manager.record_ack(ack.msg_id, ack.chunk_index);
            }
            continue;
        }

        // 2. Мгновенная отправка ACK отправителю на любой полученный блок данных
        AckPayload ack_data{ .msg_id = chunk_hdr.msg_id, .chunk_index = chunk_hdr.chunk_index };
        ChunkHeader ack_hdr{
            .packet_counter = ++tx_counter,
            .msg_id = chunk_hdr.msg_id,
            .chunk_index = chunk_hdr.chunk_index,
            .total_chunks = 1,
            .payload_type = TYPE_ACK,
            .chunk_len = sizeof(AckPayload)
        };
        send_raw_frame(sock_fd, relay_addr, room_id, my_slot, shared_key, sign_sk,
                       ack_hdr, reinterpret_cast<const uint8_t*>(&ack_data), sizeof(AckPayload));

        if (chunk_hdr.chunk_len > FIXED_PAYLOAD_SIZE || chunk_hdr.chunk_index >= chunk_hdr.total_chunks) {
            continue;
        }

        // 3. Защита от Memory Bomb: очистка зависших буферов по TTL (30 секунд)
        auto now = std::chrono::steady_clock::now();
        for (auto it = incoming_messages.begin(); it != incoming_messages.end(); ) {
            if (now - it->second.last_updated > ASSEMBLY_TTL) {
                std::cerr << "\n[!] Dropped incomplete message #" << it->first << " due to 30s TTL timeout.\n> " << std::flush;
                it = incoming_messages.erase(it);
            } else {
                ++it;
            }
        }

        // Добавление чанка в буфер сборки
        auto& msg_buf = incoming_messages[chunk_hdr.msg_id];
        if (msg_buf.total_chunks == 0) {
            msg_buf.total_chunks = chunk_hdr.total_chunks;
            msg_buf.payload_type = chunk_hdr.payload_type;
            msg_buf.chunks.resize(chunk_hdr.total_chunks);
        }

        msg_buf.last_updated = now;

        if (msg_buf.chunks[chunk_hdr.chunk_index].empty()) {
            const uint8_t* payload_ptr = decrypted.data() + sizeof(ChunkHeader);
            msg_buf.chunks[chunk_hdr.chunk_index].assign(payload_ptr, payload_ptr + chunk_hdr.chunk_len);
            msg_buf.received_count++;
        }

        // Сборка при получении всех фрагментов
        if (msg_buf.received_count == msg_buf.total_chunks) {
            std::vector<uint8_t> full_payload;
            for (const auto& c : msg_buf.chunks) {
                full_payload.insert(full_payload.end(), c.begin(), c.end());
            }

            if (msg_buf.payload_type == TYPE_TEXT) {
                std::string full_text(full_payload.begin(), full_payload.end());
                std::cout << "\r[Peer]: " << full_text << "\n> " << std::flush;
            } else if (msg_buf.payload_type == TYPE_FILE) {
                if (full_payload.size() >= sizeof(FileMetaHeader)) {
                    FileMetaHeader meta{};
                    std::memcpy(&meta, full_payload.data(), sizeof(FileMetaHeader));

                    std::string safe_filename = fs::path(meta.filename).filename().string();
                    if (safe_filename.empty() || safe_filename == "." || safe_filename == "..") {
                        safe_filename = "downloaded_file.bin";
                    }

                    const uint8_t* file_data = full_payload.data() + sizeof(FileMetaHeader);
                    size_t file_data_len = full_payload.size() - sizeof(FileMetaHeader);

                    bool integrity_ok = true;
                    if (meta.verify_integrity == 1) {
                        unsigned char calculated_hash[crypto_generichash_BYTES];
                        crypto_generichash(calculated_hash, sizeof(calculated_hash), file_data, file_data_len, nullptr, 0);
                        if (sodium_memcmp(calculated_hash, meta.file_hash, sizeof(calculated_hash)) != 0) {
                            integrity_ok = false;
                        }
                    }

                    fs::path save_path = fs::path("downloads") / safe_filename;
                    std::ofstream outfile(save_path, std::ios::binary);
                    outfile.write(reinterpret_cast<const char*>(file_data), file_data_len);
                    outfile.close();

                    if (!integrity_ok) {
                        std::cout << "\r[!] ALERT: Hash mismatch for " << safe_filename << "!\n> " << std::flush;
                    } else if (meta.verify_integrity == 1) {
                        std::cout << "\r[+] File received & VERIFIED [BLAKE2b OK]: " << save_path.string() 
                                  << " (" << file_data_len << " bytes)\n> " << std::flush;
                    } else {
                        std::cout << "\r[+] File saved: " << save_path.string() 
                                  << " (" << file_data_len << " bytes)\n> " << std::flush;
                    }
                }
            }

            incoming_messages.erase(chunk_hdr.msg_id);
        }
    }
}

// Надежная отправка полезной нагрузки с повтором потерянных чанков (ACK/Retransmit)
bool send_payload_reliable(int sock_fd, const sockaddr_in& relay_addr, uint32_t room_id, 
                           uint8_t my_slot, const unsigned char* shared_key, const unsigned char* sign_sk,
                           uint8_t payload_type, const uint8_t* data, size_t total_size, 
                           std::atomic<uint64_t>& tx_counter) {

    uint32_t msg_id = randombytes_random();
    uint16_t total_chunks = static_cast<uint16_t>((total_size + FIXED_PAYLOAD_SIZE - 1) / FIXED_PAYLOAD_SIZE);
    if (total_chunks == 0) total_chunks = 1;

    std::unordered_set<uint16_t> pending_chunks;
    for (uint16_t i = 0; i < total_chunks; ++i) pending_chunks.insert(i);

    for (int attempt = 1; attempt <= MAX_RETRIES && !pending_chunks.empty(); ++attempt) {
        for (uint16_t idx : pending_chunks) {
            size_t offset = idx * FIXED_PAYLOAD_SIZE;
            size_t current_chunk_len = (total_size == 0) ? 0 : std::min(FIXED_PAYLOAD_SIZE, total_size - offset);

            ChunkHeader chunk_hdr{
                .packet_counter = ++tx_counter,
                .msg_id = msg_id,
                .chunk_index = idx,
                .total_chunks = total_chunks,
                .payload_type = payload_type,
                .chunk_len = static_cast<uint32_t>(current_chunk_len)
            };

            const uint8_t* chunk_src = (total_size > 0) ? (data + offset) : nullptr;
            send_raw_frame(sock_fd, relay_addr, room_id, my_slot, shared_key, sign_sk,
                           chunk_hdr, chunk_src, current_chunk_len);

            usleep(200); // Предотвращение насыщения локального UDP буфера
        }

        // Ожидание подтверждений
        std::unique_lock<std::mutex> lock(g_ack_manager.mtx);
        g_ack_manager.cv.wait_for(lock, RETRY_TIMEOUT, [&]() {
            for (auto it = pending_chunks.begin(); it != pending_chunks.end(); ) {
                if (g_ack_manager.acked_chunks[msg_id].contains(*it)) {
                    it = pending_chunks.erase(it);
                } else {
                    ++it;
                }
            }
            return pending_chunks.empty();
        });
    }

    bool success = pending_chunks.empty();
    g_ack_manager.cleanup(msg_id);
    return success;
}

int main() {
    if (sodium_init() < 0) return 1;

    std::ifstream config_file("config.json");
    if (!config_file.is_open()) {
        std::cerr << "[-] config.json not found!\n";
        return 1;
    }

    json cfg;
    try { config_file >> cfg; } catch (...) { return 1; }

    std::string my_sk_hex = cfg["my_private_key"];
    std::string my_sign_sk_hex = cfg["my_sign_private_key"];
    std::string my_sign_pk_hex = cfg["my_sign_public_key"];
    std::string peer_pk_hex = cfg["peer_public_key"];
    std::string relay_ip = cfg["relay_ip"];
    uint16_t relay_port = cfg["relay_port"];
    uint32_t room_id = cfg["room_id"];
    uint8_t my_slot = cfg["peer_slot"];

    unsigned char my_sk[crypto_box_SECRETKEYBYTES];
    unsigned char my_sign_sk[crypto_sign_SECRETKEYBYTES];
    unsigned char my_sign_pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char peer_pk[crypto_box_PUBLICKEYBYTES];

    sodium_hex2bin(my_sk, sizeof(my_sk), my_sk_hex.c_str(), my_sk_hex.length(), nullptr, nullptr, nullptr);
    sodium_hex2bin(my_sign_sk, sizeof(my_sign_sk), my_sign_sk_hex.c_str(), my_sign_sk_hex.length(), nullptr, nullptr, nullptr);
    sodium_hex2bin(my_sign_pk, sizeof(my_sign_pk), my_sign_pk_hex.c_str(), my_sign_pk_hex.length(), nullptr, nullptr, nullptr);
    sodium_hex2bin(peer_pk, sizeof(peer_pk), peer_pk_hex.c_str(), peer_pk_hex.length(), nullptr, nullptr, nullptr);

    unsigned char shared_key[crypto_box_BEFORENMBYTES];
    if (crypto_box_beforenm(shared_key, peer_pk, my_sk) != 0) return 1;

    int sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in relay_addr{};
    relay_addr.sin_family = AF_INET;
    relay_addr.sin_port = htons(relay_port);
    inet_pton(AF_INET, relay_ip.c_str(), &relay_addr.sin_addr);

    std::atomic<uint64_t> tx_counter{ static_cast<uint64_t>(std::chrono::system_clock::now().time_since_epoch().count()) };

    std::jthread rx_worker(receiver_thread, sock_fd, relay_addr, room_id, my_slot, shared_key, my_sign_sk, std::ref(tx_counter));

    std::cout << "[+] Connected to Room #" << room_id << " (Slot " << int(my_slot) << ").\n"
              << "[*] Channel Features: Anti-Replay Window (64), ARQ Retransmission, 30s TTL, 1024B Traffic Padding.\n> " << std::flush;

    // Регистрационный пакет
    RegisterPacket reg_pkt{};
    reg_pkt.room_id = room_id;
    reg_pkt.peer_slot = my_slot;
    reg_pkt.is_register = 0xFF;
    std::memcpy(reg_pkt.sign_pk, my_sign_pk, crypto_sign_PUBLICKEYBYTES);
    size_t reg_data_len = sizeof(uint32_t) + sizeof(uint8_t) + sizeof(uint8_t) + crypto_sign_PUBLICKEYBYTES;
    crypto_sign_detached(reg_pkt.signature, nullptr, reinterpret_cast<const unsigned char*>(&reg_pkt), reg_data_len, my_sign_sk);

    sendto(sock_fd, &reg_pkt, sizeof(reg_pkt), 0, reinterpret_cast<sockaddr*>(&relay_addr), sizeof(relay_addr));

    std::string input;
    while (std::getline(std::cin, input)) {
        if (input.empty()) continue;

        if (input.rfind("/sendfile ", 0) == 0) {
            std::string args = input.substr(10);
            bool verify_strict = false;
            std::string filepath;

            if (args.rfind("/s ", 0) == 0) {
                verify_strict = true;
                filepath = args.substr(3);
            } else {
                filepath = args;
            }

            if (!fs::exists(filepath)) {
                std::cout << "[-] File does not exist: " << filepath << "\n> " << std::flush;
                continue;
            }

            std::ifstream file(filepath, std::ios::binary);
            std::vector<uint8_t> file_bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
            file.close();

            FileMetaHeader meta{};
            std::string filename = fs::path(filepath).filename().string();
            std::strncpy(meta.filename, filename.c_str(), sizeof(meta.filename) - 1);
            meta.verify_integrity = verify_strict ? 1 : 0;
            crypto_generichash(meta.file_hash, sizeof(meta.file_hash), file_bytes.data(), file_bytes.size(), nullptr, 0);

            std::vector<uint8_t> file_payload(sizeof(FileMetaHeader) + file_bytes.size());
            std::memcpy(file_payload.data(), &meta, sizeof(FileMetaHeader));
            std::memcpy(file_payload.data() + sizeof(FileMetaHeader), file_bytes.data(), file_bytes.size());

            std::cout << "[*] Sending '" << filename << "' (" << file_bytes.size() << " bytes) with ACK confirmation...\n";
            bool ok = send_payload_reliable(sock_fd, relay_addr, room_id, my_slot, shared_key, my_sign_sk,
                                            TYPE_FILE, file_payload.data(), file_payload.size(), tx_counter);
            if (ok) {
                std::cout << "[+] File delivery confirmed!\n> " << std::flush;
            } else {
                std::cout << "[!] Delivery timed out: some chunks were lost.\n> " << std::flush;
            }
        } else {
            bool ok = send_payload_reliable(sock_fd, relay_addr, room_id, my_slot, shared_key, my_sign_sk,
                                            TYPE_TEXT, reinterpret_cast<const uint8_t*>(input.data()), input.size(), tx_counter);
            if (!ok) {
                std::cout << "[!] Message delivery unconfirmed (peer offline?)\n";
            }
            std::cout << "> " << std::flush;
        }
    }

    close(sock_fd);
    return 0;
}