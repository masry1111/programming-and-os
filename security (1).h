#ifndef SECURITY_H
#define SECURITY_H

// AES uses a 256-bit key (32 bytes) and a 128-bit IV (16 bytes)
int aes_encrypt(unsigned char *plaintext, int plaintext_len, unsigned char *key, unsigned char *iv, unsigned char *ciphertext);
int aes_decrypt(unsigned char *ciphertext, int ciphertext_len, unsigned char *key, unsigned char *iv, unsigned char *plaintext);

#endif
