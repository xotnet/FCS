/*

 Lib usage /
	1. Encrypt: fcs_encrypt(char* data, int dataLength, char* key, int keyLength)
	2. Decrypt: fcs_decrypt(char* data, int dataLength, char* key, int keyLength)
	?. The data buffer will be overwritten.

*/

static void rotate_bits(unsigned char *data, size_t n, unsigned shift, int left) {
    shift %= 8;
    while (shift--) {
        if (left) {
            unsigned char carry = data[0] >> 7;

            for (size_t i = n; i-- > 0;) {
                unsigned char next = data[i] >> 7;
                data[i] = (unsigned char)((data[i] << 1) | carry);
                carry = next;
            }
        } else {
            unsigned char carry = data[n - 1] & 1;

            for (size_t i = 0; i < n; ++i) {
                unsigned char next = data[i] & 1;
                data[i] = (unsigned char)((data[i] >> 1) | (carry << 7));
                carry = next;
            }
        }
    }
}

void fcs_encrypt(unsigned char* buf, int bufSize, unsigned char* key, int keySize) {
    for (int round = 0; round < 16; ++round) {
        rotate_bits(buf, bufSize, key[round%keySize%8], 1);
        for (int i = 0; i<bufSize; ++i) {
            int keyExponent = (key[0] | (key[i%keySize] << 16)) + i;

            int indexFromKey = key[(i+1)%keySize] + key[(i+2)%keySize];
            buf[i] += key[keyExponent%keySize] + indexFromKey - keyExponent;

            int randKeyIndex = key[0] * key[i%keySize];
            char operand = key[i%keySize] & key[randKeyIndex % keySize];
            buf[i] ^= key[keyExponent%keySize] ^ operand;

            int index = key[i%keySize]%bufSize;
            char temp = buf[i];
            buf[i] = buf[index];
            buf[index] = temp;

            buf[i] += indexFromKey%bufSize == i ? 1 : buf[indexFromKey%bufSize];
        }
        for (int i = 0; i<bufSize; ++i) {
            int index = key[i%keySize] * key[(i+3)%keySize];
            buf[index%bufSize] += (index+1)%bufSize == i ? 7 : index + buf[(index+1)%bufSize];
        }
    }
}

void fcs_decrypt(unsigned char* buf, int bufSize, unsigned char* key, int keySize) {
    for (int round = 15; round >= 0; --round) {
        for (int i = bufSize-1; i>=0; --i) {
            int index = key[i%keySize] * key[(i+3)%keySize];
            buf[index%bufSize] -= (index+1)%bufSize == i ? 7 : index + buf[(index+1)%bufSize];
        }
        for (int i = bufSize-1; i>=0; --i) {
            int indexFromKey = key[(i+1)%keySize] + key[(i+2)%keySize];
            buf[i] -= indexFromKey%bufSize == i ? 1 : buf[indexFromKey%bufSize];
        	int index = key[i%keySize]%bufSize;
            char temp = buf[index];
            buf[index] = buf[i];
            buf[i] = temp;

            int keyExponent = (key[0] | (key[i%keySize] << 16)) + i;

            int randKeyIndex = key[0] * key[i%keySize];
            char operand = key[i%keySize] & key[randKeyIndex % keySize];
            buf[i] ^= key[keyExponent%keySize] ^ operand;
            buf[i] -= key[keyExponent%keySize] + indexFromKey - keyExponent;
        }
        rotate_bits(buf, bufSize, key[round%keySize%8], 0);
    }
}
