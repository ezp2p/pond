#pragma once

#include <cstdio>
#include <string>

/* A link as a QR code in the terminal, to scan into Puddle (ezp2p/puddle#224). Nothing is printed when built without
 * libqrencode, or for a text too long for a QR code. */
void print_qr(FILE *out, const std::string &text);
