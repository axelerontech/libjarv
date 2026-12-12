#ifndef JARVTERM_H
#define JARVTERM_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum jarvterm_color {
    JARVTERM_RESET = 0,
    JARVTERM_RED = 1,
    JARVTERM_GREEN = 2,
    JARVTERM_YELLOW = 3,
    JARVTERM_BLUE = 4,
    JARVTERM_CYAN = 5,
    JARVTERM_GRAY = 6,
    JARVTERM_BOLD = 7
} jarvterm_color_t;

typedef struct jarvterm_info {
    uint16_t width;
    uint16_t height;
    bool is_tty;
    bool supports_color;
} jarvterm_info_t;

/* Queries stdout. Non-terminals report zero dimensions and no color. */
jarvterm_info_t jarvterm_query(void);

/* Returns a static, NUL-terminated escape sequence (reset for unknown colors). */
const char* jarvterm_ansi_code(jarvterm_color_t color);

/* Raw mode affects stdin process-wide. Serialize mode changes. */
/* Returns true when raw mode is active, false on non-TTY stdin or failure. */
bool jarvterm_enable_raw_mode(void);
/* Returns true if restored or already disabled, false if restoration fails. */
bool jarvterm_disable_raw_mode(void);

#ifdef __cplusplus
}
#endif

#endif
