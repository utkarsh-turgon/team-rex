/* Secure boot: checks the firmware signature before jumping to the application.
 *
 * Quantum-vulnerable (ECDSA P-256, ROM key, not updatable) - finding F-036.
 * Cannot be changed on deployed T200 units; hardware revision required.
 * See docs/runbooks/t200-secure-boot.md. Images are dual-signed (ECDSA P-256 +
 * ML-DSA-65, signing/firmware_sign.py v2) so new hardware can enforce the PQ leg. */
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
