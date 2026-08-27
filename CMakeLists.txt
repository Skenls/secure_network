cmake_minimum_required(VERSION 3.20)
project(secure_net CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

list(APPEND CMAKE_PREFIX_PATH "/opt/homebrew" "/usr/local")

find_path(SODIUM_INCLUDE_DIR sodium.h PATHS /opt/homebrew/include /usr/local/include REQUIRED)
find_library(SODIUM_LIBRARY NAMES sodium PATHS /opt/homebrew/lib /usr/local/lib REQUIRED)

include(FetchContent)
FetchContent_Declare(
    json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
)
FetchContent_MakeAvailable(json)

include_directories(${SODIUM_INCLUDE_DIR})

# 1. Генератор ключей
add_executable(keygen src/keygen.cpp)
target_link_libraries(keygen PRIVATE ${SODIUM_LIBRARY} nlohmann_json::nlohmann_json)

# 2. Сервер-ретранслятор (теперь требует libsodium для проверки подписей)
add_executable(relay src/relay.cpp)
target_link_libraries(relay PRIVATE ${SODIUM_LIBRARY})

# 3. Интерактивный зашифрованный чат
add_executable(chat src/chat.cpp)
target_link_libraries(chat PRIVATE ${SODIUM_LIBRARY} nlohmann_json::nlohmann_json)