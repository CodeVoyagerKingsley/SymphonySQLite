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
if(WIN32)
	set(_SYM_OPENSSL_STATIC_DEFAULT TRUE)
else()
	# Unix 系统 libcrypto.a 通常为非 PIC，不能链入共享库；默认使用系统共享库
	set(_SYM_OPENSSL_STATIC_DEFAULT FALSE)
endif()
set(OPENSSL_USE_STATIC_LIBS ${_SYM_OPENSSL_STATIC_DEFAULT} CACHE BOOL "Link OpenSSL statically")
find_package(OpenSSL REQUIRED)

# MSVC 运行库：默认 Debug=/MDd、Release=/MT；允许外部以 -DCMAKE_MSVC_RUNTIME_LIBRARY 覆盖（如 CI 动态 OpenSSL）
if(MSVC AND NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
	set(SYM_MSVC_RUNTIME_OPTS
			$<$<CONFIG:Debug>:/MDd>
			$<$<CONFIG:Release>:/MT>
			$<$<CONFIG:RelWithDebInfo>:/MT>
			$<$<CONFIG:MinSizeRel>:/MT>)
endif()

# ---------- 可选特性：列级加密（动态加载 SymphonyCrypto） ----------
option(SYMPHONY_ENABLE_COL_CRYPTO "Enable column-level crypto via dynamic SymphonyCrypto" ON)

# SymphonyCrypto 运行时库（主仓库内部预编译模块，测试不得 skip）：按平台 staging 到输出目录
if(SYMPHONY_ENABLE_COL_CRYPTO)
	if(WIN32)
		set(SYMPHONY_CRYPTO_RUNTIME_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/SymphonyCrypto/windows/SymphonyCrypto.dll")
		set(SYMPHONY_CRYPTO_RUNTIME_NAME "SymphonyCrypto.dll")
	elseif(UNIX AND NOT APPLE)
		set(SYMPHONY_CRYPTO_RUNTIME_SOURCE "${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/SymphonyCrypto/linux/SymphonyCrypto.so")
		set(SYMPHONY_CRYPTO_RUNTIME_NAME "libsymphonycrypto.so")
	else()
		message(FATAL_ERROR "SYMPHONY_ENABLE_COL_CRYPTO is only supported on Windows and Linux")
	endif()
	if(NOT EXISTS "${SYMPHONY_CRYPTO_RUNTIME_SOURCE}")
		message(FATAL_ERROR "SymphonyCrypto runtime library not found: ${SYMPHONY_CRYPTO_RUNTIME_SOURCE}")
	endif()
endif()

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

# 将 SymphonyCrypto 运行时库复制到共享库/测试可执行所在输出目录（$<TARGET_FILE_DIR> 处理多配置）
if(SYMPHONY_ENABLE_COL_CRYPTO)
	add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
			COMMAND ${CMAKE_COMMAND} -E copy_if_different
					"${SYMPHONY_CRYPTO_RUNTIME_SOURCE}"
					"$<TARGET_FILE_DIR:${PROJECT_NAME}>/${SYMPHONY_CRYPTO_RUNTIME_NAME}"
			COMMENT "Staging SymphonyCrypto runtime library"
	)
	install(FILES "${SYMPHONY_CRYPTO_RUNTIME_SOURCE}"
			DESTINATION bin
			RENAME "${SYMPHONY_CRYPTO_RUNTIME_NAME}")
endif()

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
		SQLITE_THREADSAFE=1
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

		target_compile_options(${PROJECT_NAME} PRIVATE ${SYM_MSVC_RUNTIME_OPTS})
	else()
		# 如果是 Windows 下的 MinGW，可在此处按需补充 GCC 专属编译选项
		target_compile_options(${PROJECT_NAME} PRIVATE
				-Wall -Wextra
		)
	endif()

	target_link_libraries(${PROJECT_NAME} PRIVATE
			kernel32 user32 gdi32 winspool
			shell32 ole32 oleaut32 uuid comdlg32
			advapi32 ws2_32 crypt32 bcrypt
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

	# 通用测试目标配置（汇总入口、单测试与冒烟可执行共用）
	function(sym_configure_test_target tgt)
		target_include_directories(${tgt} PRIVATE
				${CMAKE_CURRENT_SOURCE_DIR}/src
				${SQLITE3MC_ROOT}
		)
		target_compile_definitions(${tgt} PRIVATE
				SYMPHONYSQLITE_LIBRARY
				SYMPHONY_EXPECTED_VERSION="${PROJECT_VERSION}"
		)
		if(MSVC)
			target_compile_options(${tgt} PRIVATE ${SYM_MSVC_RUNTIME_OPTS})
			target_link_libraries(${tgt} PRIVATE
					kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib bcrypt.lib
			)
		else()
			if(UNIX)
				target_link_libraries(${tgt} PRIVATE pthread dl)
			elseif(MINGW)
				target_link_libraries(${tgt} PRIVATE pthread bcrypt)
				target_link_options(${tgt} PRIVATE -Wl,--enable-auto-import)
			endif()
		endif()
		set_target_properties(${tgt} PROPERTIES
				RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
		)
		# 确保 SymphonyCrypto 运行时与每个测试可执行位于同一目录（尤其 MSVC 多配置）
		if(SYMPHONY_ENABLE_COL_CRYPTO)
			add_custom_command(TARGET ${tgt} POST_BUILD
					COMMAND ${CMAKE_COMMAND} -E copy_if_different
							"${SYMPHONY_CRYPTO_RUNTIME_SOURCE}"
							"$<TARGET_FILE_DIR:${tgt}>/${SYMPHONY_CRYPTO_RUNTIME_NAME}"
					COMMENT "Staging SymphonyCrypto runtime next to ${tgt}"
			)
		endif()
	endfunction()

	# plans/14 P-01：全量测试开关（冒烟专用构建可关闭以缩短 CI 时间）
	option(SYMPHONY_BUILD_FULL_TESTS "Build full test suite (col_crypto + aggregate + single tests)" ON)
	if(SYMPHONY_BUILD_FULL_TESTS)

	# 列级加密专用测试 (C 语言编译)
	add_executable(test_col_crypto test/test_col_crypto.c)
	target_link_libraries(test_col_crypto PRIVATE ${PROJECT_NAME})
	target_include_directories(test_col_crypto PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/src
			${SQLITE3MC_ROOT}
	)
	target_compile_options(test_col_crypto PRIVATE -std=c11)
	if(MSVC)
		target_compile_options(test_col_crypto PRIVATE ${SYM_MSVC_RUNTIME_OPTS} /UNDEBUG)
		target_link_libraries(test_col_crypto PRIVATE
				kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib bcrypt.lib
		)
	else()
		target_compile_options(test_col_crypto PRIVATE -UNDEBUG)
		if(UNIX)
			target_link_libraries(test_col_crypto PRIVATE pthread dl)
		elseif(MINGW)
			target_link_libraries(test_col_crypto PRIVATE pthread bcrypt)
			# MinGW: 启用自动导入，确保 __imp_ 符号可用
			target_link_options(test_col_crypto PRIVATE -Wl,--enable-auto-import)
		endif()
	endif()
	set_target_properties(test_col_crypto PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	)
	if(SYMPHONY_ENABLE_COL_CRYPTO)
		add_custom_command(TARGET test_col_crypto POST_BUILD
				COMMAND ${CMAKE_COMMAND} -E copy_if_different
						"${SYMPHONY_CRYPTO_RUNTIME_SOURCE}"
						"$<TARGET_FILE_DIR:test_col_crypto>/${SYMPHONY_CRYPTO_RUNTIME_NAME}"
				COMMENT "Staging SymphonyCrypto runtime next to test_col_crypto"
		)
	endif()
	add_test(NAME test_col_crypto COMMAND test_col_crypto)
	set_tests_properties(test_col_crypto PROPERTIES
			LABELS "col_crypto"
			TIMEOUT 60
	)
	# plans/17-COVERAGE-80：内部工具单元测试（直接编译 src/InternalUtils.cpp，不新增公共 ABI）
	add_executable(test_26_internal_utils
			test/internal/test_26_internal_utils.cpp
			src/InternalUtils.cpp
	)
	target_include_directories(test_26_internal_utils PRIVATE
			${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	if(SYMPHONY_ENABLE_SIMD)
		target_compile_definitions(test_26_internal_utils PRIVATE SYMPHONY_USE_SIMD)
		if(MSVC)
			target_compile_options(test_26_internal_utils PRIVATE /arch:AVX2)
		else()
			target_compile_options(test_26_internal_utils PRIVATE -mavx2 -msse4.2)
		endif()
	endif()
	set_target_properties(test_26_internal_utils PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	)
	add_test(NAME test_26_internal_utils COMMAND test_26_internal_utils)
	set_tests_properties(test_26_internal_utils PROPERTIES
			LABELS "full"
			TIMEOUT 60
	)

	# 原有测试（拆分版：test_main.cpp 骨架 + test_*.cpp 独立测试文件）
	file(GLOB TEST_SOURCES "test/test_*.cpp")
	list(FILTER TEST_SOURCES EXCLUDE REGEX "test/test_(main|single_main)\\.cpp$")
	if(TEST_SOURCES)
		add_executable(SymphonySQLiteTests test/test_main.cpp ${TEST_SOURCES})
		target_link_libraries(SymphonySQLiteTests PRIVATE ${PROJECT_NAME} OpenSSL::Crypto)
		sym_configure_test_target(SymphonySQLiteTests)
		add_test(NAME SymphonySQLiteTests COMMAND SymphonySQLiteTests)
		set_tests_properties(SymphonySQLiteTests PROPERTIES
				LABELS "full"
				TIMEOUT 420
				RESOURCE_LOCK "timing_sensitive"
		)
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
				test_21_rekey_backup
				test_22_risk_hardening
				test_23_encryption_layer
				test_24_cross_consistency
				test_25_coverage_edges
				test_27_encryption_migration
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
				if(t STREQUAL "test_24_cross_consistency")
					# X-01 逻辑转储 SHA-256 向量：直接使用 OpenSSL SHA256 作为独立参考实现
					target_link_libraries(${t} PRIVATE OpenSSL::Crypto)
				endif()
				add_test(NAME ${t} COMMAND ${t})
				# 每个独立测试进程使用专属输出目录，避免 ctest -jN 并行时文件冲突
				set_tests_properties(${t} PROPERTIES
						LABELS "full"
						TIMEOUT 300
						ENVIRONMENT "SYMPHONY_TEST_DIR=test_output_single/${t}"
				)
				if(t STREQUAL "test_09_write_perf" OR t STREQUAL "test_10_query_perf")
					# 写入/查询压测创建 10000 行同步写入，串行执行避免相互争用导致 CI 超时
					set_tests_properties(${t} PROPERTIES RESOURCE_LOCK "perf")
				endif()
				if(t STREQUAL "test_23_encryption_layer" OR t STREQUAL "test_25_coverage_edges")
					# test_23 含 WRAP_ONLY <100ms 计时断言；避免与 RSA keygen 等重负载测试并行争用
					set_tests_properties(${t} PROPERTIES RESOURCE_LOCK "timing_sensitive")
				endif()
			endif()
		endforeach()
	endif()
	endif() # SYMPHONY_BUILD_FULL_TESTS

	# plans/14 P-01：冒烟用例集 S-01~S-04（独立可执行 + LABELS smoke + TIMEOUT 30）
	option(SYMPHONY_BUILD_SMOKE_TESTS "Build smoke test executables (S-01~S-04)" ON)
	if(SYMPHONY_BUILD_SMOKE_TESTS)
	set(SMOKE_TEST_NAMES
			smoke_01_open_close
			smoke_02_table_create
			smoke_03_insert_select
			smoke_04_transaction_rollback
	)
	foreach(t ${SMOKE_TEST_NAMES})
		add_executable(${t} test/test_single_main.cpp test/test_smoke.cpp)
		target_link_libraries(${t} PRIVATE ${PROJECT_NAME})
		target_compile_definitions(${t} PRIVATE
				SYM_SINGLE_TEST_FUNC=run_${t}
				SYM_SINGLE_TEST_NAME="${t}"
		)
		sym_configure_test_target(${t})
		add_test(NAME ${t} COMMAND ${t})
		set_tests_properties(${t} PROPERTIES
				LABELS "smoke"
				TIMEOUT 30
				ENVIRONMENT "SYMPHONY_TEST_DIR=test_output_smoke/${t}"
		)
	endforeach()
	endif() # SYMPHONY_BUILD_SMOKE_TESTS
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
		target_compile_options(column_crypto_example PRIVATE ${SYM_MSVC_RUNTIME_OPTS})
		target_link_libraries(column_crypto_example PRIVATE
				kernel32.lib ws2_32.lib crypt32.lib advapi32.lib user32.lib gdi32.lib bcrypt.lib
		)
	else()
		if(UNIX)
			target_link_libraries(column_crypto_example PRIVATE pthread dl)
		elseif(MINGW)
			target_link_libraries(column_crypto_example PRIVATE pthread bcrypt)
			target_link_options(column_crypto_example PRIVATE -Wl,--enable-auto-import)
		endif()
	endif()
	set_target_properties(column_crypto_example PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	)
endif()

# ============================================================
# Fuzz 目标（libFuzzer + ASan，仅 nightly/手动工作流启用）
# ============================================================
option(BUILD_FUZZERS "Build libFuzzer harnesses (fuzz/)" OFF)
if(BUILD_FUZZERS)
	if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
		message(FATAL_ERROR "BUILD_FUZZERS requires Clang (libFuzzer)")
	endif()
	target_compile_options(${PROJECT_NAME} PRIVATE
			-fsanitize=fuzzer-no-link,address
			-fno-omit-frame-pointer
			-g
	)
	target_link_options(${PROJECT_NAME} PRIVATE -fsanitize=fuzzer-no-link,address)
	foreach(fuzz_target fuzz_sidecar_open fuzz_query_params)
		add_executable(${fuzz_target} fuzz/${fuzz_target}.cpp)
		target_link_libraries(${fuzz_target} PRIVATE ${PROJECT_NAME})
		target_include_directories(${fuzz_target} PRIVATE
				${CMAKE_CURRENT_SOURCE_DIR}/include
				${CMAKE_CURRENT_BINARY_DIR}/include
		)
		target_compile_options(${fuzz_target} PRIVATE
				-fsanitize=fuzzer,address
				-fno-omit-frame-pointer
				-g
		)
		target_link_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address)
		if(UNIX)
			target_link_libraries(${fuzz_target} PRIVATE pthread dl)
		endif()
		set_target_properties(${fuzz_target} PROPERTIES
				RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
		)
	endforeach()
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
				advapi32.lib ws2_32.lib crypt32.lib bcrypt.lib
		)
		target_compile_options(SymphonyKeygen PRIVATE ${SYM_MSVC_RUNTIME_OPTS})
	elseif(WIN32)
		target_link_libraries(SymphonyKeygen PRIVATE
				OpenSSL::Crypto
				kernel32 user32 gdi32 winspool
				shell32 ole32 oleaut32 uuid comdlg32
				advapi32 ws2_32 crypt32 bcrypt
		)
	else()
		target_link_libraries(SymphonyKeygen PRIVATE OpenSSL::Crypto)
		if(UNIX)
			target_link_libraries(SymphonyKeygen PRIVATE pthread dl)
		endif()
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