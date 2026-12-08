/* Link-only stand-in: esp_console_get_completion() (tab completion, not reached from
 * esp_console_run) references linenoise's completion list; the interactive line editor is not
 * part of this harness. */
#include <stddef.h>
#include "linenoise/linenoise.h"
void linenoiseAddCompletion(linenoiseCompletions *lc, const char *str) { (void)lc; (void)str; }
