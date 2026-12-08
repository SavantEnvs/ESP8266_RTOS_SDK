/*
 * Force-included (-include) into upstream's AFL drivers (components/lwip/test_afl_host/
 * test_dns.c, test_dhcp_server.c, test_dhcp_client.c) so that each process handles exactly
 * ONE input. Upstream runs them under __AFL_LOOP(1000), but the code under test keeps static
 * state that the drivers never reset: dns.c's dns_table/dns_requests (a rejected response
 * leaves the "test" entry ASKING, so every later dns_enqueue("test") is a duplicate that keeps the stale
 * txid), dhcpserver.c's lease list and address pool, and dhcp.c's struct dhcp state machine.
 * Without the persistent loop the AFL fork server starts every input from main(), so the
 * result of an input depends only on that input. afl-clang-fast defines __AFL_LOOP on the
 * command line; -include is processed after it, so this replaces it.
 */
#ifndef MAYHEM_AFL_ONE_INPUT_H
#define MAYHEM_AFL_ONE_INPUT_H
#undef __AFL_LOOP
static int mayhem_afl_one_input_done;
#define __AFL_LOOP(_n) (!mayhem_afl_one_input_done++)
#endif
