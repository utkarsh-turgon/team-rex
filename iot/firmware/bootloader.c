/* Secure boot: checks the firmware signature before jumping to the application. */
#include <stdint.h>
#include "uecc/uECC.h"
#include "sha256.h"

/* Public key in ROM; cannot be changed after manufacture */
static const uint8_t FIRMWARE_PUBKEY[64] = { /* P-256 public key, 64 bytes */ 0 };

int verify_firmware_image(const uint8_t *image, uint32_t len, const uint8_t sig[64]) {
    uint8_t digest[32];
    sha256(image, len, digest);
    return uECC_verify(FIRMWARE_PUBKEY, digest, sizeof(digest), sig, uECC_secp256r1());
}
