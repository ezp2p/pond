#include "qr.h"

#ifdef HAVE_QRENCODE
#include <qrencode.h>
#include <unistd.h>
#endif

void print_qr(FILE *out, const std::string &text) {
#ifdef HAVE_QRENCODE
    QRcode *qr = QRcode_encodeString8bit(text.c_str(), 0, QR_ECLEVEL_L);
    if (!qr) return;
    /* two rows of modules per line. A terminal is told black on white; elsewhere (a log, nearly always light text on
     * dark) the light modules are the ones filled in */
    const bool tty = isatty(fileno(out));
    const int w = qr->width, quiet = 2;
    auto light = [&](int x, int y) {
        return x < 0 || y < 0 || x >= w || y >= w || !(qr->data[y * w + x] & 1);
    };
    for (int y = -quiet; y < w + quiet; y += 2) {
        std::string line = tty ? "\033[97;40m" : "";
        for (int x = -quiet; x < w + quiet; x++) {
            const bool top = light(x, y), bottom = light(x, y + 1);
            line += top && bottom ? "█" : top ? "▀" : bottom ? "▄" : " ";
        }
        if (tty) line += "\033[0m";
        fprintf(out, "%s\n", line.c_str());
    }
    QRcode_free(qr);
    fflush(out);
#else
    (void)out;
    (void)text;
#endif
}
