cmake_minimum_required(VERSION 3.20)
project(SymphonySQLite VERSION 2.5.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# 强制使用 VS 2022 的主工具链
set(CMAKE_VS_PLATFORM_TOOLSET "v143")
# ---------- UTF-8 编码 (Windows) ----------
if(MSVC)
	add_compile_options(/utf-8)
	add_definitions(-D_UNICODE -DUNICODE)
endif()

# ---------- 输出目录 ----------
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

foreach(config Debug Release RelWithDebInfo MinSizeRel)
	string(TOUPPER ${config} config_upper)
	set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${config_upper} ${CMAKE_BINARY_DIR}/lib/${config})
	set(CMAKE_LIBRARY_OUTPUT_DIRECTORY_${config_upper} ${CMAKE_BINARY_DIR}/bin/${config})
	set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_${config_upper} ${CMAKE_BINARY_DIR}/bin/${config})
endforeach()

# ============================================================
# sqlite3mc (amalgamation) 配置
# ============================================================
set(SQLITE3MC_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/sqlite3mc")
set(SQLITE3MC_SRC "${SQLITE3MC_ROOT}/sqlite3mc_amalgamation.c")
set(SQLITE3MC_HEADER "${SQLITE3MC_ROOT}/sqlite3mc_amalgamation.h")

if(NOT EXISTS "${SQLITE3MC_SRC}")
	message(FATAL_ERROR "sqlite3mc_amalgamation.c not found: ${SQLITE3MC_SRC}")
endif()
if(NOT EXISTS "${SQLITE3MC_HEADER}")
	message(FATAL_ERROR "sqlite3mc_amalgamation.h not found: ${SQLITE3MC_HEADER}")
endif()

# ============================================================
# OpenSSL 配置（静态库，已安装到本地）
# ============================================================
set(OPENSSL_ROOT_DIR "H:/openssl/OpenSSL-4.0.1-MinGW64-14.2.0-static")
set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(OpenSSL REQUIRED)

# ---------- 源文件 ----------
set(LIB_SOURCES
		# 你的封装层
		src/SymphonySQLite.cpp
		src/AsyncQueue.cpp
		src/BufferPool.cpp
		src/InternalUtils.cpp
		# 加密版 SQLite 引擎（直接编译进库）
		${SQLITE3MC_SRC}
)

# ---------- 公共头文件（直接放在 include/ 下）----------
set(LIB_PUBLIC_HEADERS
		include/SymphonySQLite.h
		include/Export.h
)

# ---------- 创建共享库 ----------
add_library(${PROJECT_NAME} SHARED ${LIB_SOURCES})

# ---------- 头文件路径 ----------
target_include_directories(${PROJECT_NAME}
		PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
		$<INSTALL_INTERFACE:include>
		PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/src
		${SQLITE3MC_ROOT}
		${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/concurrentqueue
)

# ============================================================
# 编译定义（sqlite3mc + 项目）
# ============================================================
target_compile_definitions(${PROJECT_NAME} PRIVATE
		SQLITE_THREADSAFE=2
		SQLITE_HAS_CODEC
		SQLITE_TEMP_STORE=2
		SQLITE_ENABLE_FTS5
		SQLITE_ENABLE_JSON1
		SQLITE_USE_URI
		SYMPHONYSQLITE_LIBRARY   # 导出库时定义的宏
)

# ---------- 可选特性开关 ----------
option(SYMPHONY_ENABLE_SIMD "Enable SIMD accelerated routines" ON)
if(SYMPHONY_ENABLE_SIMD)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SYMPHONY_USE_SIMD)
	if(MSVC)
		target_compile_options(${PROJECT_NAME} PRIVATE /arch:AVX2)
	else()
		target_compile_options(${PROJECT_NAME} PRIVATE -mavx2 -msse4.2)
	endif()
endif()

option(SYMPHONY_ENABLE_ASYNC_QUEUE "Enable lock‑free async write queue" ON)
if(SYMPHONY_ENABLE_ASYNC_QUEUE)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SYMPHONY_ASYNC_QUEUE)
endif()

option(SYMPHONY_USE_MMAP "Enable memory-mapped I/O (experimental)" ON)
if(SYMPHONY_USE_MMAP)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SYMPHONY_USE_MMAP)
endif()

option(SYMPHONY_ENABLE_ATOMICS "Enable custom atomic operations overlay" ON)
if(SYMPHONY_ENABLE_ATOMICS)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SYMPHONY_ATOMICS)
endif()

option(SYMPHONY_BUFFER_POOL "Enable entry‑count buffer pooling" ON)
if(SYMPHONY_BUFFER_POOL)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SYMPHONY_BUFFER_POOL)
endif()

# 链接 OpenSSL
target_link_libraries(${PROJECT_NAME} PRIVATE OpenSSL::Crypto)

# ---------- 平台相关 ----------
if(WIN32)
	target_compile_definitions(${PROJECT_NAME} PRIVATE
			_CRT_SECURE_NO_WARNINGS
			NOMINMAX
			_WINDOWS
			_WIN32_WINNT=0x0A00
	)

	if(MSVC)
		target_compile_options(${PROJECT_NAME} PRIVATE
				/W4
				/wd4251
				/wd4996
		)

		target_compile_options(${PROJECT_NAME} PRIVATE
				$<$<CONFIG:Debug>:/MDd>
				$<$<CONFIG:Release>:/MT>
				$<$<CONFIG:RelWithDebInfo>:/MT>
				$<$<CONFIG:MinSizeRel>:/MT>
		)
	else()
		# 如果是 Windows 下的 MinGW，可在此处按需补充 GCC 专属编译选项
		target_compile_options(${PROJECT_NAME} PRIVATE
				-Wall -Wextra
		)
	endif()

	target_link_libraries(${PROJECT_NAME} PRIVATE
			kernel32 user32 gdi32 winspool
			shell32 ole32 oleaut32 uuid comdlg32
			advapi32 ws2_32 crypt32
	)
else()
	target_compile_options(${PROJECT_NAME} PRIVATE
			-Wall -Wextra -Wpedantic
			-fvisibility=hidden -fPIC
	)
	if(UNIX)
		target_link_libraries(${PROJECT_NAME} PRIVATE
				pthread dl
		)
	elseif(MINGW)
		target_link_libraries(${PROJECT_NAME} PRIVATE
				pthread
		)
	endif()
endif()

# ---------- 符号可见性与导出头 ----------
set_target_properties(${PROJECT_NAME} PROPERTIES
		VERSION ${PROJECT_VERSION}
		SOVERSION 1
		CXX_VISIBILITY_PRESET hidden
		VISIBILITY_INLINES_HIDDEN ON
		OUTPUT_NAME ${PROJECT_NAME}
		DEBUG_POSTFIX ""
		RUNTIME_OUTPUT_NAME ${PROJECT_NAME}
		ARCHIVE_OUTPUT_NAME ${PROJECT_NAME}
)

# 自动生成导出头（直接放在 include/ 下）
include(GenerateExportHeader)
generate_export_header(${PROJECT_NAME}
		BASE_NAME SYMPHONYSQLITE
		EXPORT_FILE_NAME include/SymphonySQLiteExport.h
)

# ---------- 版本号映射到头文件 ----------
configure_file(
		"${CMAKE_CURRENT_SOURCE_DIR}/version.h.in"
		"${CMAKE_CURRENT_BINARY_DIR}/include/version.h"
)

# ---------- 版本资源文件（可选）----------
if(WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/version.rc.in")
	configure_file(
			"${CMAKE_CURRENT_SOURCE_DIR}/version.rc.in"
			"${CMAKE_CURRENT_BINARY_DIR}/version.rc"
	)
	target_sources(${PROJECT_NAME} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/version.rc")
endif()

# ============================================================
# 安装规则
# ============================================================
install(TARGETS ${PROJECT_NAME}
		EXPORT ${PROJECT_NAME}Targets
		LIBRARY DESTINATION lib
		ARCHIVE DESTINATION lib
		RUNTIME DESTINATION bin
		INCLUDES DESTINATION include
)

# 安装 include 目录下所有文件
install(DIRECTORY include/ DESTINATION include)

install(EXPORT ${PROJECT_NAME}Targets
		FILE ${PROJECT_NAME}Targets.cmake
		NAMESPACE ${PROJECT_NAME}::
		DESTINATION lib/cmake/${PROJECT_NAME}
)

# ============================================================
# 测试
# ============================================================
option(BUILD_TESTS "Build unit tests" ON)
if(BUILD_TESTS)
	enable_testing()
	file(GLOB TEST_SOURCES "test/*.cpp")
	if(TEST_SOURCES)
		add_executable(SymphonySQLiteTests ${TEST_SOURCES})
		target_link_libraries(SymphonySQLiteTests PRIVATE ${PROJECT_NAME})

		target_include_directories(SymphonySQLiteTests PRIVATE
				${CMAKE_CURRENT_SOURCE_DIR}/src
				${SQLITE3MC_ROOT}
		)

		target_compile_definitions(SymphonySQLiteTests PRIVATE SYMPHONYSQLITE_LIBRARY)

		if(MSVC)
			target_compile_options(SymphonySQLiteTests PRIVATE
					$<$<CONFIG:Debug>:/MDd>
					$<$<CONFIG:Release>:/MT>
					$<$<CONFIG:RelWithDebInfo>:/MT>
					$<$<CONFIG:MinSizeRel>:/MT>
			)
			target_link_libraries(SymphonySQLiteTests PRIVATE
					kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib
			)
		else()
			if(UNIX)
				target_link_libraries(SymphonySQLiteTests PRIVATE pthread dl)
			elseif(MINGW)
				target_link_libraries(SymphonySQLiteTests PRIVATE pthread)
			endif()
		endif()

		set_target_properties(SymphonySQLiteTests PROPERTIES
				RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
		)
		add_test(NAME SymphonySQLiteTests COMMAND SymphonySQLiteTests)
	endif()
endif()

# ============================================================
# 密钥生成工具
# ============================================================
option(BUILD_KEYGEN "Build RSA key generator tool" ON)
if(BUILD_KEYGEN)
	add_executable(SymphonyKeygen tools/keygen.cpp)
	target_include_directories(SymphonyKeygen PRIVATE ${OPENSSL_INCLUDE_DIR})
	if(MSVC)
		target_link_libraries(SymphonyKeygen PRIVATE
				OpenSSL::Crypto
				kernel32.lib user32.lib gdi32.lib winspool.lib
				shell32.lib ole32.lib oleaut32.lib uuid.lib comdlg32.lib
				advapi32.lib ws2_32.lib crypt32.lib
		)
		target_compile_options(SymphonyKeygen PRIVATE
				$<$<CONFIG:Debug>:/MDd>
				$<$<CONFIG:Release>:/MT>
				$<$<CONFIG:RelWithDebInfo>:/MT>
				$<$<CONFIG:MinSizeRel>:/MT>
		)
	else()
		target_link_libraries(SymphonyKeygen PRIVATE
				OpenSSL::Crypto
				kernel32 user32 gdi32 winspool
				shell32 ole32 oleaut32 uuid comdlg32
				advapi32 ws2_32 crypt32
		)
	endif()
	set_target_properties(SymphonyKeygen PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	)
endif()

# ============================================================
# 配置摘要
# ============================================================
message(STATUS "=========================================")
message(STATUS "SymphonySQLite Configuration:")
message(STATUS "  Project: ${PROJECT_NAME}")
message(STATUS "  Version: ${PROJECT_VERSION}")
message(STATUS "  Platform: ${CMAKE_SYSTEM_NAME}")
message(STATUS "  C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  sqlite3mc: Embedded (amalgamation)")
message(STATUS "  OpenSSL: ${OPENSSL_INCLUDE_DIR}")
message(STATUS "  OpenSSL lib: ${OPENSSL_CRYPTO_LIBRARY}")
if(MSVC)
	message(STATUS "  MSVC Runtime: Debug=/MDd, Release=/MT")
endif()
message(STATUS "  Features:")
message(STATUS "    SIMD:            ${SYMPHONY_ENABLE_SIMD}")
message(STATUS "    Async queue:     ${SYMPHONY_ENABLE_ASYNC_QUEUE}")
message(STATUS "    mmap:            ${SYMPHONY_USE_MMAP}")
message(STATUS "    Atomics:         ${SYMPHONY_ENABLE_ATOMICS}")
message(STATUS "    Buffer pool:     ${SYMPHONY_BUFFER_POOL}")
message(STATUS "  Tests: ${BUILD_TESTS}")
message(STATUS "  Keygen: ${BUILD_KEYGEN}")
message(STATUS "=========================================")