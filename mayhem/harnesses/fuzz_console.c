/* components/console: the UART command line. esp_console_run() splits the line
 * (split_argv.c: quoting/escapes) and dispatches to a registered command, whose argtable3
 * spec (argtable3.c) parses the arguments, as the SDK's console examples do (wifi join,
 * ints, strings, literals, file names, doubles). The input is one command line. Commands are
 * registered once in LLVMFuzzerInitialize (read-only afterwards); each command's argtable
 * results are reset by arg_parse on every call. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "esp_console.h"
#include "argtable3/argtable3.h"

static struct {
    struct arg_str *ssid, *password;
    struct arg_int *timeout, *channel;
    struct arg_lit *verbose;
    struct arg_end *end;
} join_args;
static struct {
    struct arg_dbl *gain;
    struct arg_file *file;
    struct arg_rex *mac;
    struct arg_end *end;
} cfg_args;

static int join_cmd(int argc, char **argv) {
    int n = arg_parse(argc, argv, (void **)&join_args);
    if (n) { arg_print_errors(stderr, join_args.end, argv[0]); return 1; }
    volatile size_t s = strlen(join_args.ssid->sval[0]);
    if (join_args.password->count) s += strlen(join_args.password->sval[0]);
    if (join_args.timeout->count) s += join_args.timeout->ival[0];
    return 0;
}
static int cfg_cmd(int argc, char **argv) {
    int n = arg_parse(argc, argv, (void **)&cfg_args);
    if (n) { arg_print_errors(stderr, cfg_args.end, argv[0]); return 1; }
    for (int i = 0; i < cfg_args.file->count; i++) {
        volatile size_t s = strlen(cfg_args.file->basename[i]) + strlen(cfg_args.file->extension[i]);
        (void)s;
    }
    return 0;
}
static int plain_cmd(int argc, char **argv) {
    volatile size_t s = 0;
    for (int i = 0; i < argc; i++) s += strlen(argv[i]);
    return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    esp_console_config_t cfg = {.max_cmdline_length = 256, .max_cmdline_args = 8};
    esp_console_init(&cfg);
    join_args.ssid = arg_str1(NULL, NULL, "<ssid>", "SSID");
    join_args.password = arg_str0(NULL, NULL, "<pass>", "PSK");
    join_args.timeout = arg_int0("t", "timeout", "<t>", "ms");
    join_args.channel = arg_int0("c", "channel", "<n>", "channel");
    join_args.verbose = arg_litn("v", "verbose", 0, 3, "verbose");
    join_args.end = arg_end(4);
    cfg_args.gain = arg_dbl0("g", "gain", "<x>", "gain");
    cfg_args.file = arg_filen("f", "file", "<path>", 0, 3, "files");
    cfg_args.mac = arg_rex0("m", "mac", "^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", "<mac>", ARG_REX_ICASE, "mac");
    cfg_args.end = arg_end(4);
    const esp_console_cmd_t cmds[] = {
        {.command = "join", .help = "join AP", .func = join_cmd, .argtable = &join_args},
        {.command = "cfg", .help = "config", .func = cfg_cmd, .argtable = &cfg_args},
        {.command = "echo", .help = "echo", .func = plain_cmd},
    };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) esp_console_cmd_register(&cmds[i]);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *line = malloc(size + 1);
    if (!line) return 0;
    memcpy(line, data, size);
    line[size] = 0;
    int ret = 0;
    (void)esp_console_run(line, &ret);
    free(line);
    return 0;
}
