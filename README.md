# 🛡️ Secure_network: Zero-Knowledge Encrypted Overlay Network

[![C++20](https://img.shields.io/badge/Language-C%2B%2B20-blue.svg?style=flat-square)](https://en.cppreference.com/w/cpp/20)
[![CMake](https://img.shields.io/badge/Build-CMake%203.20%2B-064F8C.svg?style=flat-square&logo=cmake)](https://cmake.org/)
[![libsodium](https://img.shields.io/badge/Crypto-libsodium-4A154B.svg?style=flat-square)](https://doc.libsodium.org/)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux-lightgrey.svg?style=flat-square)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE)

**Secure_network** — легковесный, высокозащищенный оверлейный транспорт и E2EE-терминал реального времени на базе современного **C++20** и **libsodium**. 

Проект спроектирован для безопасного обмена сообщениями и передачи файлов произвольного объема через ненадежные сети и NAT с использованием слепого (Zero-Knowledge) UDP-ретранслятора.

---

## ⚡ Ключевые преимущества и безопасность

| Компонент | Технология / Механизм | Преимущество |
| :--- | :--- | :--- |
| **Сквозное шифрование (E2EE)** | **X25519 + ChaCha20-Poly1305** | Военный класс криптографии (AEAD). Провайдеры, релей и сторонние наблюдатели видят только криптографический шум. |
| **Защита от угона слотов** | **Цифровые подписи Ed25519** | Открытые сетевые заголовки подписываются клиентом. Релей мгновенно отбрасывает спуфинг-пакеты и DoS-попытки. |
| **Устойчивость к Replay & Out-of-Order** | **Anti-Replay Sliding Window (64-bit)** | Пакеты защищены от атак повтора. Пакеты, пришедшие не по порядку через UDP, обрабатываются корректно без сбоев. |
| **Надежная доставка чанков** | **Selective ARQ (ACK + Retransmit)** | Гарантированная передача файлов в нестабильных сетях с автоматическим повтором потерянных фрагментов. |
| **Защита от анализа трафика** | **Constant-Size Traffic Padding** | Все UDP-пакеты добиваются случайными байтами до строго фиксированного размера (1154 байта), скрывая тип передаваемых данных. |
| **Защита от Memory Bomb** | **30s TTL Assembly Buffer** | Буфер сборки автоматически очищает зависшие или неполные сообщения/файлы при обрыве соединения. |
| **Защита от Path Traversal** | **Strict Filename Sanitization** | Полное отсечение путей при приеме файлов исключает перезапись системных файлов (`../../`). |
| **Контроль целостности** | **BLAKE2b Generic Hash** | Строгая проверка хеш-суммы файлов перед сохранением на диск (`/sendfile /s`). |

---

## 📐 Структура сетевого кадра (Wire Format)

Каждый пакет в сети выровнен до фиксированной длины **1154 байта**:

```text
+-------------------------------------------------------------------------------+
|                             PUBLIC PACKET HEADER                              |
+-------------------+-------------------+-------------------+-------------------+
|  Room ID (4 B)    |  Peer Slot (1 B)  |  Nonce (24 B)     | Signature (64 B)  |
+-------------------+-------------------+-------------------+-------------------+
|                        AUTHENTICATED CIPHERTEXT (AEAD)                        |
+-------------------+-------------------+-------------------+-------------------+
|  Poly1305 MAC     |                   ENCRYPTED CONTAINER                     |
|     (16 B)        |                                                           |
|                   +-----------------------------------------------------------+
|                   |                      CHUNK HEADER                         |
|                   |  Packet Counter (8 B)  |  Message ID (4 B)                 |
|                   |  Chunk Index (2 B)     |  Total Chunks (2 B)               |
|                   |  Payload Type (1 B)    |  Chunk Length (4 B)               |
|                   +-----------------------------------------------------------+
|                   |                      PAYLOAD DATA                         |
|                   |  Raw Text / File Chunk / FileMetaHeader                   |
|                   +-----------------------------------------------------------+
|                   |                    RANDOM PADDING                         |
|                   |  Cryptographic noise up to 1024 Bytes total payload       |
+-------------------+-----------------------------------------------------------+

```

---

## 📦 Сборка проекта

### Требования

* **Компилятор C++:** Clang 13+ (macOS/Linux) или GCC 11+ с поддержкой **C++20**.
* **Сборщик:** CMake 3.20+.
* **Библиотеки:** `libsodium` (библиотека `nlohmann/json` скачивается автоматически через CMake FetchContent).

### Установка зависимостей

**macOS (Homebrew):**

```bash
brew install cmake libsodium pkg-config

```

**Debian / Ubuntu:**

```bash
sudo apt update && sudo apt install -y build-essential cmake libsodium-dev pkg-config

```

### Компиляция

```bash
git clone https://github.com/Skenls/secure_network.git
cd secure_network

cmake -B build
cmake --build build

```

После сборки в папке `build/` будут созданы три бинарных файла:

* `keygen` — утилита генерации ключевых пар X25519 и Ed25519.
* `relay` — сервер-ретранслятор.
* `chat` — защищенный терминальный клиент.

---

## 🚀 Быстрый старт

### 1. Запуск сервера-ретранслятора

Релей можно запустить на локальной машине или внешнем сервере:

```bash
./build/relay port

```

### 2. Развертывание клиентов

Создайте две изолированные папки для участников:

```bash
mkdir -p client_alice client_bob
cp build/keygen build/chat client0/
cp build/chat build/keygen client1/

```

### 3. Генерация ключей

**Клиент0 (Слот 1):**

```bash
cd client0
./keygen

```

*Утилита создаст `config.json` и выведет открытый ключ шифрования клиента0.*

**Клиент1 (Слот 2):**

```bash
cd ../client1
./keygen

```

*Утилита создаст `config.json` и выведет открытый ключ шифрования клиента1.*

### 4. Настройка `config.json`

Отредактируйте файлы конфигурации:

* В `client0/config.json` укажите `"peer_slot": 1` и вставьте ключ клиента1 в поле `"peer_public_key"`.
* В `client1/config.json` укажите `"peer_slot": 2` и вставьте ключ клиента0 в поле `"peer_public_key"`.

Пример итогового `config.json`:

```json
{
    "relay_ip": "127.0.0.1",
    "relay_port": 8080,
    "room_id": 777,
    "peer_slot": 1,
    "my_private_key": "<64_hex_chars_x25519_sk>",
    "my_sign_private_key": "<128_hex_chars_ed25519_sk>",
    "my_sign_public_key": "<64_hex_chars_ed25519_pk>",
    "peer_public_key": "<64_hex_chars_peer_x25519_pk>"
}

```

### 5. Запуск защищенной сессии

В терминале клиента0:

```bash
cd client0 && ./chat

```

В терминале клиента1:

```bash
cd client1 && ./chat

```

---

## 💬 Команды терминала

* **Обычный текст:** Просто введите сообщение и нажмите `Enter`. Длинный текст автоматически разбивается на чанки по 1 КБ и шифруется.
* **Передача файла:**
```text
> /sendfile document.pdf

```


* **Передача файла со строгой верификацией хеша (BLAKE2b):**
```text
> /sendfile /s secret_archive.zip

```


*(Все полученные файлы автоматически сохраняются в каталог `downloads/` с проверкой безопасности имени файла)*

---

## 📄 Лицензия

Проект распространяется под лицензией MIT. Подробности в файле [LICENSE](https://www.google.com/search?q=LICENSE).

