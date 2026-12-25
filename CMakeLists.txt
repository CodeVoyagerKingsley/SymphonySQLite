cmake_minimum_required(VERSION 3.20)
project(SymphonySQLite VERSION 2.6.0 LANGUAGES C CXX)

# NEVER-018: 禁止内置密钥仍为 PLACEHOLDER 时构建
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/builtin_keys.h" _SYM_BUILTIN_KEYS_CONTENT)
if(_SYM_BUILTIN_KEYS_CONTENT MATCHES "PLACEHOLDER")
	message(FATAL_ERROR "builtin_keys.h still contains PLACEHOLDER; run SymphonyKeygen before building")
endif()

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
# OpenSSL 配置（可移植：优先系统/缓存/环境变量，允许用户覆盖）
# ============================================================
set(OPENSSL_ROOT_DIR "" CACHE PATH "OpenSSL 安装根目录（留空则自动搜索系统路径/环境变量）")
set(OPENSSL_USE_STATIC_LIBS TRUE)
find_package(OpenSSL REQUIRED)

# ---------- 可选特性：列级加密（动态加载 SymphonyCrypto） ----------
option(SYMPHONY_ENABLE_COL_CRYPTO "Enable column-level crypto via dynamic SymphonyCrypto" ON)

# ---------- 源文件 ----------
set(LIB_SOURCES
		# 你的封装层
		src/SymphonySQLite.cpp
		src/AsyncQueue.cpp
		src/BufferPool.cpp
		src/InternalUtils.cpp
		# 列级加密（动态加载 SymphonyCrypto，无静态依赖）
		src/ColCrypto.cpp
		src/ColCryptoAdapter.cpp
		# 加密版 SQLite 引擎（直接编译进库）
		${SQLITE3MC_SRC}
)

# ---------- 公共头文件（直接放在 include/ 下）----------
set(LIB_PUBLIC_HEADERS
		include/SymphonySQLite.h
		include/Export.h
		include/SymColCrypto.h
		include/ColCryptoAdapter.h
)

# ---------- 创建共享库 ----------
add_library(${PROJECT_NAME} SHARED ${LIB_SOURCES})

# MinGW: 导出所有符号，确保生成 __imp_ 符号
if(MINGW)
	target_link_options(${PROJECT_NAME} PRIVATE -Wl,--export-all-symbols)
endif()

# 显式设置导出宏定义（确保 dllexport 生效，使用 target_compile_definitions）
target_compile_definitions(${PROJECT_NAME} PRIVATE SymphonySQLite_EXPORTS)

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

# 列级加密（动态加载 SymphonyCrypto）
if(SYMPHONY_ENABLE_COL_CRYPTO)
	target_compile_definitions(${PROJECT_NAME} PRIVATE SYMPHONY_HAS_COL_CRYPTO)
	# 运行时动态加载，编译时不需要 SymphonyCrypto 头文件/库
	# 运行时通过 LoadLibrary/dlopen 动态发现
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
    BASE_NAME ${PROJECT_NAME}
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
	
	# 列级加密专用测试 (C 语言编译)
	add_executable(test_col_crypto test/test_col_crypto.c)
	target_link_libraries(test_col_crypto PRIVATE ${PROJECT_NAME})
	target_include_directories(test_col_crypto PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/src
			${SQLITE3MC_ROOT}
	)
	target_compile_options(test_col_crypto PRIVATE -std=c11)
	if(MSVC)
		target_compile_options(test_col_crypto PRIVATE
				$<$<CONFIG:Debug>:/MDd>
				$<$<CONFIG:Release>:/MT>
				$<$<CONFIG:RelWithDebInfo>:/MT>
				$<$<CONFIG:MinSizeRel>:/MT>
		)
		target_link_libraries(test_col_crypto PRIVATE
				kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib
		)
	else()
		if(UNIX)
			target_link_libraries(test_col_crypto PRIVATE pthread dl)
		elseif(MINGW)
			target_link_libraries(test_col_crypto PRIVATE pthread)
			# MinGW: 启用自动导入，确保 __imp_ 符号可用
			target_link_options(test_col_crypto PRIVATE -Wl,--enable-auto-import)
		endif()
	endif()
	set_target_properties(test_col_crypto PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	)
	add_test(NAME test_col_crypto COMMAND test_col_crypto)
	
	# 通用测试目标配置（汇总入口与单测试可执行共用）
	function(sym_configure_test_target tgt)
		target_include_directories(${tgt} PRIVATE
				${CMAKE_CURRENT_SOURCE_DIR}/src
				${SQLITE3MC_ROOT}
		)
		target_compile_definitions(${tgt} PRIVATE SYMPHONYSQLITE_LIBRARY)
		if(MSVC)
			target_compile_options(${tgt} PRIVATE
					$<$<CONFIG:Debug>:/MDd>
					$<$<CONFIG:Release>:/MT>
					$<$<CONFIG:RelWithDebInfo>:/MT>
					$<$<CONFIG:MinSizeRel>:/MT>
			)
			target_link_libraries(${tgt} PRIVATE
					kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib
			)
		else()
			if(UNIX)
				target_link_libraries(${tgt} PRIVATE pthread dl)
			elseif(MINGW)
				target_link_libraries(${tgt} PRIVATE pthread)
				target_link_options(${tgt} PRIVATE -Wl,--enable-auto-import)
			endif()
		endif()
		set_target_properties(${tgt} PROPERTIES
				RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
		)
	endfunction()

	# 原有测试（拆分版：test_main.cpp 骨架 + test_*.cpp 独立测试文件）
	file(GLOB TEST_SOURCES "test/test_*.cpp")
	list(FILTER TEST_SOURCES EXCLUDE REGEX "test/test_(main|single_main)\\.cpp$")
	if(TEST_SOURCES)
		add_executable(SymphonySQLiteTests test/test_main.cpp ${TEST_SOURCES})
		target_link_libraries(SymphonySQLiteTests PRIVATE ${PROJECT_NAME})
		sym_configure_test_target(SymphonySQLiteTests)
		add_test(NAME SymphonySQLiteTests COMMAND SymphonySQLiteTests)
	endif()

	# 06-TEST-SPLIT 阶段 4：每组测试生成独立可执行，供 ctest -jN 并行运行
	option(SYMPHONY_BUILD_SINGLE_TESTS "Build standalone executables for each test group" ON)
	if(SYMPHONY_BUILD_SINGLE_TESTS)
		set(SINGLE_TEST_NAMES
				test_01_simple_aes
				test_02_rsa_local
				test_03_builtin_rsa
				test_04_async_queue
				test_05_buffer_pool
				test_06_simd
				test_07_mmap
				test_08_query
				test_09_write_perf
				test_10_query_perf
				test_11_db_mgmt
				test_12_param_binding
				test_13_security
				test_14_query_param
				test_15_multithread
				test_16_external_pem
				test_17_version
				test_18_async_drain
				test_19_encrypt_mode
				test_20_sql_injection
		)
		foreach(t ${SINGLE_TEST_NAMES})
			set(src "test/${t}.cpp")
			if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${src}")
				add_executable(${t} test/test_single_main.cpp ${src})
				target_link_libraries(${t} PRIVATE ${PROJECT_NAME})
				target_compile_definitions(${t} PRIVATE
						SYM_SINGLE_TEST_FUNC=run_${t}
						SYM_SINGLE_TEST_NAME="${t}"
				)
				sym_configure_test_target(${t})
				add_test(NAME ${t} COMMAND ${t})
				# 每个独立测试进程使用专属输出目录，避免 ctest -jN 并行时文件冲突
				set_tests_properties(${t} PROPERTIES
						ENVIRONMENT "SYMPHONY_TEST_DIR=test_output_single/${t}"
				)
			endif()
		endforeach()
	endif()
endif()

# ============================================================
# 列级加密使用示例（需 SymphonyCrypto.dll 运行时存在）
# ============================================================
option(BUILD_EXAMPLES "Build usage examples" OFF)
if(BUILD_EXAMPLES)
	add_executable(column_crypto_example examples/ColumnCryptoExample.cpp)
	target_link_libraries(column_crypto_example PRIVATE ${PROJECT_NAME})
	target_include_directories(column_crypto_example PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/include
			${CMAKE_CURRENT_BINARY_DIR}/include
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	if(MSVC)
		target_compile_options(column_crypto_example PRIVATE
				$<$<CONFIG:Debug>:/MDd>
				$<$<CONFIG:Release>:/MT>
				$<$<CONFIG:RelWithDebInfo>:/MT>
				$<$<CONFIG:MinSizeRel>:/MT>
		)
		target_link_libraries(column_crypto_example PRIVATE
				kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib
		)
	else()
		if(UNIX)
			target_link_libraries(column_crypto_example PRIVATE pthread dl)
		elseif(MINGW)
			target_link_libraries(column_crypto_example PRIVATE pthread)
			target_link_options(column_crypto_example PRIVATE -Wl,--enable-auto-import)
		endif()
	endif()
	set_target_properties(column_crypto_example PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	)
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