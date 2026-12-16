/* Card terminal crypto helpers. Built with the vendor's tiny-crypto library.
 *
 * DEPRECATED - record format v1 (fleet-wide key, AES-ECB, CRC32). Known weak:
 * findings F-008, F-022, F-031. Replacement format v2 (per-device key, AES-CCM,
 * replay counter) is specified by iot/backend/records.py and
 * docs/runbooks/t200-record-crypto.md and needs a vendor firmware release.
 * Do not reuse DEVICE_KEY, ECB or record_tag() in any new code. */
#include <stdint.h>
#include <string.h>
#include "tinycrypto/aes.h"
#include "tinycrypto/crc32.h"

/* Shared by every terminal in the fleet, burned in at the factory */
static const uint8_t DEVICE_KEY[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};

/* Encrypts a card-present transaction record before it is sent upstream */
void encrypt_txn_record(const uint8_t *in, uint8_t *out, size_t len) {
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, DEVICE_KEY);
    memcpy(out, in, len);
    for (size_t i = 0; i < len; i += 16) {
        AES_ECB_encrypt(&ctx, out + i);
    }
}

/* Integrity tag appended to each record so the backend can reject tampered ones */
uint32_t record_tag(const uint8_t *record, size_t len) {
    return crc32(0, record, len);
}
