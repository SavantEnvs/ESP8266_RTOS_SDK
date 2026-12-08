/* Host wrapper around upstream's components/lwip/test_afl_host/network_mock.c.
 *
 * Upstream's pbuf_alloc() mock does malloc(MEMP_PBUF_POOL) for a struct pbuf, but
 * MEMP_PBUF_POOL is the index of the PBUF_POOL memp pool (a small enum value), not a size, so
 * the harness's own pbuf header lands in a too-small block and ASan/UBSan stop on every input
 * before lwip parses a byte. The headers network_mock.c includes are pulled in first (their
 * include guards make its own #includes no-ops), then MEMP_PBUF_POOL is redefined for the mock's
 * body only. Nothing in lwip or dhcpserver is affected: they are separate translation units. */
#include "no_warn_host.h"
#include "lwip/opt.h"
#include "lwip/def.h"
#include "lwip/memp.h"
#include "lwip/pbuf.h"
#include "lwip/udp.h"
#include "tcpip_adapter.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#define MEMP_PBUF_POOL sizeof(struct pbuf)
#include "network_mock.c"
