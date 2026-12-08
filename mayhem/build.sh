#!/usr/bin/env bash
# mayhem/build.sh — host fuzz harnesses for ESP8266_RTOS_SDK components.
#
# The SDK cross-compiles for xtensa-lx106 and has no host build, so (like upstream's own
# test_afl_fuzz_host dirs) each harness compiles the component sources it fuzzes directly, with
# the small host stand-ins in mayhem/include and mayhem/harnesses/*_host*.c / *_stubs.c.
# Outputs: /mayhem/fuzz_* (libFuzzer, incl. the C++ fuzz_nvs), /mayhem/fuzz_*-standalone, /mayhem/spiffs_afl_test (AFL),
# and the SPIFFS test runner for test.sh in mayhem/out/spiffs-test. All build output is under
# mayhem/out/ (gitignored by mayhem/.gitignore), so a re-run is incremental-safe and offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
H=mayhem/harnesses
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"
C=components
FL="$SANITIZER_FLAGS $DEBUG_FLAGS"

# LeakSanitizer off for every ASan target (leaks are not the bug class fuzzed here).
$CXX $FL -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
$CXX $FL -m32 -c mayhem/lsan_off.cc -o "$OUT/lsan_off32.o"
$CC $FL -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
$CC $FL -m32 -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main32.o"

# link <name> <m32:0|1> <cflags...> -- <sources...>
link() {
  local name="$1" m32="$2"; shift 2
  local cflags=() srcs=()
  while [ "$1" != "--" ]; do cflags+=("$1"); shift; done; shift
  srcs=("$@")
  local arch="" sfx=""
  [ "$m32" = 1 ] && { arch="-m32"; sfx=32; }
  # shellcheck disable=SC2086
  $CC $FL $arch $LIB_FUZZING_ENGINE "${cflags[@]}" "${srcs[@]}" "$OUT/lsan_off$sfx.o" -o "/mayhem/$name"
  # shellcheck disable=SC2086
  $CC $FL $arch "${cflags[@]}" "${srcs[@]}" "$OUT/standalone_main$sfx.o" "$OUT/lsan_off$sfx.o" -o "/mayhem/$name-standalone"
}

# 1) heap allocator (components/heap/src/esp_heap_caps.c). -m32: block headers keep pointers in
#    uint32_t words with bit 31 as the in-use tag (the chip's 32-bit ABI).
#    -fno-sanitize=bool: with CONFIG_HEAP_TRACING off (the Kconfig default) _heap_caps_malloc reads
#    its `bool trace` uninitialized on every call; it has no effect there (mem2_blk_t is mem_blk_t,
#    so both head sizes are equal), and UBSan's bool check would otherwise stop every input.
link fuzz_heap_caps 1 -fno-sanitize=bool -Imayhem/include -I$C/heap/include -I$C/heap/port/esp8266/include -I$C/esp_common/include \
  -- $C/heap/src/esp_heap_caps.c $H/fuzz_heap_caps.c

# 2) http_parser (HTTP server/client parser)
link fuzz_http_parser 0 -I$C/http_parser/include -- $C/http_parser/src/http_parser.c $H/fuzz_http_parser.c

# 3) jsmn JSON tokenizer
link fuzz_jsmn 0 -I$C/jsmn/include -- $C/jsmn/src/jsmn.c $H/fuzz_jsmn.c

# 4-6) wpa_supplicant parsers
W=(-Imayhem/include -I$C/esp_event/include -I$C/wpa_supplicant/include/esp_supplicant
   -I$C/wpa_supplicant/src/esp_supplicant -I$C/heap/include -I$C/heap/port/esp8266/include
   -I$C/wpa_supplicant/include -I$C/wpa_supplicant/port/include -I$C/wpa_supplicant/src
   -I$C/wpa_supplicant/src/utils -I$C/wpa_supplicant/src/crypto -I$C/esp_common/include
   -I$C/esp8266/include -DESP_SUPPLICANT -DESP_PLATFORM -DCONFIG_WPS -D__ESP_FILE__=__FILE__)
S=$C/wpa_supplicant/src
WU=($S/utils/common.c $S/utils/wpabuf.c $S/utils/wpa_debug.c $H/wpa_host_shims.c $H/esp_heap_host.c)
link fuzz_wpa_json 0 "${W[@]}" -- $H/fuzz_wpa_json.c $S/utils/json.c $S/utils/base64.c "${WU[@]}"
link fuzz_wps_parse 0 "${W[@]}" -- $H/fuzz_wps_parse.c $S/wps/wps_attr_parse.c "${WU[@]}"
link fuzz_wpa_ie 0 "${W[@]}" -- $H/fuzz_wpa_ie.c $S/common/wpa_common.c $H/wpa_crypto_stubs.c "${WU[@]}"

# 6b) esp_console command line (commands.c + split_argv.c + argtable3). split_argv.c defines a
#     GCC nested function that clang rejects, so that one file is compiled by gcc (same ASan+UBSan
#     flags; it gets no libFuzzer edge counters). -fno-sanitize=function: argtable3 dispatches its
#     reset/scan/check/error callbacks through void* function-pointer casts by design.
gcc $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -c -Imayhem/include $C/console/split_argv.c -o "$OUT/split_argv.o"
link fuzz_console 0 -fno-sanitize=function -Imayhem/include -I$C/console -I$C/esp8266/include -I$C/esp_common/include \
  -- $C/console/commands.c "$OUT/split_argv.o" $C/console/argtable3/argtable3.c $H/console_link_stubs.c $H/fuzz_console.c

# 6c) freemodbus slave PDU handlers. mayhem/modbus_host has the Kconfig-default sdkconfig.h and a
#     FreeRTOS.h stand-in (port.h only uses its tick macro); assert.h is force-included because
#     mbfuncholding.c calls assert() without including it (the IDF build pulls it in elsewhere).
M=$C/freemodbus
link fuzz_modbus_pdu 0 -include assert.h -Imayhem/modbus_host -Imayhem/include -I$M/port -I$M/modbus/include \
  -- $M/modbus/functions/mbfuncholding.c $M/modbus/functions/mbfuncinput.c $M/modbus/functions/mbfunccoils.c \
     $M/modbus/functions/mbfuncdisc.c $M/modbus/functions/mbutils.c $H/fuzz_modbus_pdu.c

# 6d) NVS (components/nvs_flash): mount + read a partition whose bytes are the fuzz input. Built
#     as upstream's own host test (test_nvs_host/Makefile) builds it: C++, -DLINUX_TARGET (no-op
#     Lock, mock CRC), plaintext partitions only: no Kconfig in this SDK declares
#     CONFIG_NVS_ENCRYPTION, so no ESP8266 build can turn it on and nvs_encr.cpp / the encrypted
#     partition (component.mk drops them when it is unset) never reach a device. -DNO_DEBUG_STORAGE is upstream's switch
#     for the host-only Storage::debugCheck() self-check, which the device build never compiles.
#     -include stddef.h: intrusive_list.h uses size_t without including it (the IDF build gets
#     it transitively). esp_partition_* is provided by the harness over the input buffer.
N=$C/nvs_flash
NV=(-std=c++11 -DLINUX_TARGET -DNO_DEBUG_STORAGE -include stddef.h -D__ESP_FILE__=__FILE__
    "-DIDF_DEPRECATED(x)=__attribute__((deprecated(x)))" -Imayhem/include -I$N/include -I$N/src
    -I$N/mock/int -I$C/spi_flash/include -I$C/esp_common/include -I$C/esp8266/include)
NVSRC=($N/src/nvs_types.cpp $N/src/nvs_api.cpp $N/src/nvs_page.cpp $N/src/nvs_pagemanager.cpp
       $N/src/nvs_storage.cpp $N/src/nvs_item_hash_list.cpp $N/src/nvs_handle_simple.cpp
       $N/src/nvs_handle_locked.cpp $N/src/nvs_partition_manager.cpp $N/src/nvs_partition.cpp
       $N/mock/int/crc.cpp $H/fuzz_nvs.cpp)
# shellcheck disable=SC2086
$CXX $FL $LIB_FUZZING_ENGINE "${NV[@]}" "${NVSRC[@]}" "$OUT/lsan_off.o" -o /mayhem/fuzz_nvs
# shellcheck disable=SC2086
$CXX $FL "${NV[@]}" "${NVSRC[@]}" "$OUT/standalone_main.o" "$OUT/lsan_off.o" -o /mayhem/fuzz_nvs-standalone

# 6e) esp_http_server request handling (httpd_parse.c/httpd_uri.c/httpd_txrx.c/httpd_sess.c over
#     http_parser). mayhem/httpd_host stands in for the FreeRTOS task API and esp_timer that only
#     osal.h and the session LRU counter use; httpd_main.c (server task, sockets) is not built.
#     The two CONFIG_ values are the Kconfig defaults.
HS=$C/esp_http_server
link fuzz_httpd_req 0 -DCONFIG_HTTPD_MAX_REQ_HDR_LEN=512 -DCONFIG_HTTPD_MAX_URI_LEN=512 -D__ESP_FILE__=__FILE__ \
  -Imayhem/httpd_host -Imayhem/include -I$HS/include -I$HS/src -I$HS/src/port/esp8266 -I$HS/src/util \
  -I$C/http_parser/include -I$C/esp_common/include \
  -- $HS/src/httpd_parse.c $HS/src/httpd_uri.c $HS/src/httpd_txrx.c $HS/src/httpd_sess.c \
     $C/http_parser/src/http_parser.c $H/fuzz_httpd_req.c

# 6f) websocket client transport (tcp_transport/transport_ws.c over transport.c): the server's
#     upgrade response and frames. The handshake's base64 and SHA-1 are the device build's own
#     mbedtls code from the components/mbedtls/mbedtls submodule, built with the SDK's
#     mbedtls/esp_config.h (library/sha1.c with MBEDTLS_SHA1_ALT -> port/esp_sha1.c over port/esp8266/sha1.c, as on
#     the chip) and the Kconfig-default sdkconfig.h in mayhem/kconfig. The real esp-tls/esp_tls.h
#     is used too (mbedtls headers only; transport.c uses just its error-tracker type).
#     -funsigned-char: xtensa's ABI char is unsigned, and the frame-length code shifts plain-char
#     header bytes.
T=$C/tcp_transport; MB=$C/mbedtls
MBI=(-Imayhem/kconfig -I$C/log/include -I$MB/port/include -I$MB/port/include/esp8266 -I$MB/mbedtls/include
     -I$C/esp8266/include -I$C/esp_common/include "-DMBEDTLS_CONFIG_FILE=\"mbedtls/esp_config.h\"")
mkdir -p "$OUT/mbedtls"
for f in $MB/mbedtls/library/base64.c $MB/mbedtls/library/sha1.c $MB/mbedtls/library/platform_util.c $MB/port/esp_sha1.c $MB/port/esp8266/sha1.c; do
  # shellcheck disable=SC2086
  $CC $FL -funsigned-char "${MBI[@]}" -c "$f" -o "$OUT/mbedtls/$(basename "$(dirname "$f")")_$(basename "$f" .c).o"
done
link fuzz_ws 0 -funsigned-char -D__ESP_FILE__=__FILE__ -Imayhem/kconfig -Imayhem/include -I$T/include -I$T/private_include \
  -I$C/esp-tls -I$C/esp8266/include -I$C/log/include -I$MB/port/include -I$MB/port/include/esp8266 -I$MB/mbedtls/include \
  "-DMBEDTLS_CONFIG_FILE=\"mbedtls/esp_config.h\"" -I$C/esp_common/include \
  -- $T/transport.c $T/transport_ws.c $T/transport_utils.c "$OUT"/mbedtls/*.o $H/fuzz_ws.c

# 6g) Wi-Fi provisioning over protocomm: protocomm.c dispatch, the security0 session endpoint
#     and the wifi_config endpoint, with their protobuf-c generated code and protobuf-c itself.
#     wifi_config.h includes lwip/inet.h (for IP4ADDR_STRLEN_MAX) from the components/lwip/lwip
#     submodule, so lwip's and its esp8266 port's include dirs come in with the Kconfig-default
#     sdkconfig.h in mayhem/kconfig.
#     UBSan relaxations (each fires on ordinary requests): 'function' (protobuf-c calls the
#     generated *_init through a generic ProtobufCMessage* function pointer by design),
#     'pointer-overflow' (protobuf_c_message_unpack computes desc->fields + 0 for messages
#     with no fields, where fields is NULL), 'shift-base' (the varint/tag decoders shift a
#     7-bit group into the sign bit of an int) and 'nonnull-attribute' (wifi_config.c memcpy's
#     an empty passphrase/bssid from a NULL protobuf bytes field, length 0).
P=$C/protocomm; WP=$C/wifi_provisioning
PRF=(-fno-sanitize=function,pointer-overflow,shift-base,nonnull-attribute -D__ESP_FILE__=__FILE__
  -Imayhem/kconfig -Imayhem/include -I$C/lwip/lwip/src/include -I$C/lwip/port/esp8266/include -I$C/lwip/include/apps/sntp
  -I$C/lwip/include/apps -I$C/freertos/include -I$C/freertos/include/freertos -I$C/freertos/include/freertos/private
  -I$C/freertos/port/esp8266/include -I$C/freertos/port/esp8266/include/freertos -I$C/heap/include
  -I$C/heap/port/esp8266/include -I$C/log/include -I$P/include/common -I$P/include/security -I$P/proto-c
  -I$P/src/common -I$WP/include -I$WP/proto-c -I$C/protobuf-c/protobuf-c -I$C/esp_common/include -I$C/esp8266/include)
PRS=($P/src/common/protocomm.c $P/proto-c/constants.pb-c.c $P/proto-c/sec0.pb-c.c
     $P/proto-c/sec1.pb-c.c $P/proto-c/session.pb-c.c $WP/src/wifi_config.c $WP/proto-c/wifi_config.pb-c.c
     $WP/proto-c/wifi_constants.pb-c.c $C/protobuf-c/protobuf-c/protobuf-c/protobuf-c.c $H/fuzz_protocomm_prov.c)
link fuzz_protocomm_prov 0 "${PRF[@]}" -- $P/src/security/security0.c "${PRS[@]}"

# 6g') the same with the session secured by security1 (security1.c: Curve25519 ECDH, PoP
#     SHA-256, AES-256-CTR), as WIFI_PROV_SECURITY_1 provisioning runs it. The crypto is the
#     device build's mbedtls (the submodule's library/*.c with the SDK's esp_config.h and its
#     port/ ALT files for AES/SHA-256 and the hardware entropy poll), built like 6f's.
#     The harness supplies esp_fill_random() (a fixed stream, restarted per input).
MBC="$OUT/mbedtls-crypto"; mkdir -p "$MBC"
for f in aes sha256 sha512 ecdh ecp ecp_curves bignum ctr_drbg entropy entropy_poll platform platform_util; do
  # shellcheck disable=SC2086
  $CC $FL "${MBI[@]}" -c "$MB/mbedtls/library/$f.c" -o "$MBC/lib_$f.o"
done
for f in esp_aes esp_sha256 esp_sha512 esp_hardware esp_mem esp8266/aes esp8266/sha256 esp8266/sha512; do
  # shellcheck disable=SC2086
  $CC $FL "${MBI[@]}" -D__ESP_FILE__=__FILE__ -I$C/heap/include -I$C/heap/port/esp8266/include -c "$MB/port/$f.c" -o "$MBC/port_${f//\//_}.o"
done
link fuzz_protocomm_sec1 0 -DPROV_SEC1 "${PRF[@]}" -I$C/esp-tls -I$MB/port/include -I$MB/port/include/esp8266 \
  -I$MB/mbedtls/include "-DMBEDTLS_CONFIG_FILE=\"mbedtls/esp_config.h\"" \
  -- $P/src/security/security1.c "${PRS[@]}" "$MBC"/*.o $H/esp_heap_host.c

# 6h) app-image verification (bootloader_support/src/esp_image_format.c, ESP8266 branch), as OTA
#     runs it on a downloaded image. The CONFIG_ values are the Kconfig defaults
#     (APP_UPDATE_CHECK_APP_SUM=y, PARTITION_TABLE_OFFSET=0x8000). -fcommon: esp_image_format.h
#     defines (not typedefs) the enum variable esp_image_spi_freq_t, so every includer has one;
#     the xtensa GCC build links that as a common symbol.
B=$C/bootloader_support
link fuzz_esp_image 0 -fcommon -DCONFIG_IDF_TARGET_ESP8266=1 -DCONFIG_PARTITION_TABLE_OFFSET=0x8000 \
  -DCONFIG_APP_UPDATE_CHECK_APP_SUM=1 -D__ESP_FILE__=__FILE__ -Imayhem/include -I$B/include -I$B/include_priv \
  -I$C/spi_flash/include -I$C/esp_common/include -I$C/esp8266/include \
  -- $B/src/esp_image_format.c $H/fuzz_esp_image.c

# 7) X.509 (tls/x509v3.c + asn1.c) as an AFL file-input target (input
#    file @@): asn1_get_next() reads the length octet past a 0/1-byte buffer, so libFuzzer stops on
#    its very first (empty) input; AFL keeps fuzzing past that crash. AFL is its own reproducer.
#    (The harness has its own file-reading main, no LLVMFuzzerTestOneInput.)
# shellcheck disable=SC2086
afl-clang-fast $FL "${W[@]}" $H/fuzz_x509.c $S/tls/x509v3.c $S/tls/asn1.c \
  $H/x509_crypto_stubs.c "${WU[@]}" "$OUT/lsan_off.o" -o /mayhem/fuzz_x509

# 8) SPIFFS: upstream's AFL harness (afl_test in src/test/test_bugreports.c, see FUZZING.md),
#    built with upstream's makefile and afl-clang-fast. UBSan 'function' (the test runner calls
#    setup/teardown through a mismatched function-pointer type) and 'alignment' (the host test
#    config packs the on-flash structs) fire on every input and are relaxed for this target only.
SP=$C/spiffs/spiffs
SPF="$SANITIZER_FLAGS -fno-sanitize=function,alignment $DEBUG_FLAGS"
mkdir -p "$OUT/spiffs-afl"
( cd "$OUT/spiffs-afl" && make -s -f "$SRC/$SP/makefile" -I "$SRC/$SP" -j"$MAYHEM_JOBS" \
    sourcedir=../../../$SP/src builddir=build CC=afl-clang-fast \
    FLAGS="$SPF" LINKEROPTIONS="$SPF" LIBS="$OUT/lsan_off.o" all )
cp "$OUT/spiffs-afl/build/linux_spiffs_test" /mayhem/spiffs_afl_test

# 8b) mDNS: upstream's AFL harness (components/mdns/test_afl_fuzz_host: test.c registers
#     services, then mdns_parse_packet() on each packet read from stdin under __AFL_LOOP), with
#     upstream's mocks. Two additive host headers in mayhem/mdns_host bring the mocks up to date
#     with mdns.c (an empty esp_timer.h, since esp32_mock.h declares that API itself, and the
#     esp_event_base_t/ESP_EVENT_ANY_ID types). -fno-sanitize=vla-bound: _mdns_restart_all_pcbs()
#     declares services[srv_count] with srv_count==0 at start-up (never indexed), on every input.
MD=$SRC/$C/mdns/test_afl_fuzz_host
mkdir -p "$OUT/mdns"
MDF=($SANITIZER_FLAGS -fno-sanitize=vla-bound $DEBUG_FLAGS -DHOOK_MALLOC_FAILED -DESP_EVENT_H_ -D__ESP_LOG_H__
     -DMDNS_TEST_MODE -I"$SRC/mayhem/mdns_host" -I. -I.. -I../include -I../private_include
     -include esp32_compat.h -include "$SRC/mayhem/mdns_host/mdns_host_compat.h"
     -I"$SRC/$C/tcpip_adapter/include" -I"$SRC/$C/esp_event/include" -I"$SRC/$C/log/include")
( cd "$MD" \
  && afl-clang-fast "${MDF[@]}" -include mdns_di.h -c ../mdns.c -o "$OUT/mdns/mdns.o" \
  && afl-clang-fast "${MDF[@]}" -c esp32_mock.c -o "$OUT/mdns/esp32_mock.o" \
  && afl-clang-fast "${MDF[@]}" -c test.c -o "$OUT/mdns/test.o" )
# shellcheck disable=SC2086
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/mdns/mdns.o" "$OUT/mdns/esp32_mock.o" "$OUT/mdns/test.o" \
  "$OUT/lsan_off.o" -o /mayhem/mdns_afl_test

# 8c) lwip: upstream's three AFL harnesses (components/lwip/test_afl_host: test_dhcp_server.c,
#     test_dhcp_client.c, test_dns.c; one packet on stdin), built as upstream's
#     Makefile builds them (MODE=dhcp_server|dhcp_client|dns: the parser source with its *_di.h
#     injected, lwip's def.c, network_mock.c, the driver; -fcommon because the driver and the mock
#     both define ip_addr_any, as gcc<10 allowed). The Makefile's `idf.py reconfigure` step only
#     generates sdkconfig.h: mayhem/kconfig/sdkconfig.h is that header, generated from the SDK's
#     Kconfig defaults (tools/kconfig_new/confgen.py, IDF_TARGET=esp8266). Its esp32 include dirs
#     are the esp8266 ones here (lwip/port/esp8266/include, freertos/port/esp8266/include).
#     mayhem/lwip_host/network_mock_host.c wraps upstream's network_mock.c to fix its pbuf_alloc()
#     size (see that file). The sources come from the components/lwip/lwip submodule.
#     The DNS driver is mayhem/lwip_host/test_dns.c, upstream's with the response sent from the
#     DNS server's address instead of 0.0.0.0, which dns_recv() always dropped (see that file).
L=$C/lwip; TA=$SRC/$L/test_afl_host
LWI=(-I"$SRC/mayhem/lwip_host" -I"$SRC/mayhem/kconfig" -I"$TA" -I"$SRC/$L/include/apps" -I"$SRC/$L/include"
     -I"$SRC/$L/lwip/src/include" -I"$SRC/$L/port/esp8266/include" -I"$SRC/$L/include/apps/sntp"
     -I"$SRC/$C/tcpip_adapter/include" -I"$SRC/$C/esp_common/include" -I"$SRC/$C/esp8266/include"
     -I"$SRC/$C/esp_event/include" -I"$SRC/$C/heap/include" -I"$SRC/$C/heap/port/esp8266/include"
     -I"$SRC/$C/freertos/include" -I"$SRC/$C/freertos/include/freertos" -I"$SRC/$C/freertos/include/freertos/private"
     -I"$SRC/$C/freertos/port/esp8266/include" -I"$SRC/$C/freertos/port/esp8266/include/freertos"
     -I"$SRC/$C/log/include")
for mode in dhcp_server dhcp_client dns; do
  extra=()
  case $mode in
    dhcp_server) di=dhcpserver_di.h; src=$SRC/$L/apps/dhcpserver/dhcpserver.c; drv=test_dhcp_server.c ;;
    dhcp_client) di=dhcp_di.h; src=$SRC/$L/lwip/src/core/ipv4/dhcp.c; drv=test_dhcp_client.c ;;
    dns) di=dns_di.h; src=$SRC/$L/lwip/src/core/dns.c; drv=$SRC/mayhem/lwip_host/test_dns.c; extra=(-DNOT_MOCK_DNS) ;;
  esac
  o="$OUT/lwip-$mode"; mkdir -p "$o"
  LWF=($SANITIZER_FLAGS $DEBUG_FLAGS -std=gnu99 -fcommon -DESP_PLATFORM '-DIDF_VER="v3.1"' -DWITH_POSIX
       -DLWIP_NO_CTYPE_H=1 "${extra[@]}" "${LWI[@]}")
  afl-clang-fast "${LWF[@]}" -include $di -c "$src" -o "$o/parser.o"
  afl-clang-fast "${LWF[@]}" -DBUILDING_DEF -include $di -c "$SRC/$L/lwip/src/core/def.c" -o "$o/def.o"
  afl-clang-fast "${LWF[@]}" -c "$SRC/mayhem/lwip_host/network_mock_host.c" -o "$o/network_mock.o"
  # One input per process (see mayhem/include/afl_one_input.h): the parsers keep static state
  # (dns_table, the dhcpserver lease list, struct dhcp) that upstream's __AFL_LOOP(1000) driver
  # never resets, so persistent mode would make each input's result depend on earlier ones.
  case $drv in /*) ;; *) drv=$TA/$drv ;; esac
  afl-clang-fast "${LWF[@]}" -include "$SRC/mayhem/include/afl_one_input.h" -c "$drv" -o "$o/test.o"
  # shellcheck disable=SC2086
  afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS "$o/parser.o" "$o/def.o" "$o/network_mock.o" "$o/test.o" \
    "$OUT/lsan_off.o" -o "/mayhem/${mode}_afl_test"
done

# 9) SPIFFS functional test suite (upstream's 89 tests), normal flags, for test.sh.
mkdir -p "$OUT/spiffs-test"
( cd "$OUT/spiffs-test" && env -u CFLAGS -u LDFLAGS make -s -f "$SRC/$SP/makefile" -I "$SRC/$SP" -j"$MAYHEM_JOBS" \
    sourcedir=../../../$SP/src builddir=build CC="$CC" FLAGS="-O1 $COVERAGE_FLAGS" LINKEROPTIONS="$COVERAGE_FLAGS" all )
echo "build.sh: done"
