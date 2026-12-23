/*

 Lib usage /
	1. Encrypt: fcs_encrypt(char* data, int dataLength, char* key, int keyLength)
	2. Decrypt: fcs_decrypt(char* data, int dataLength, char* key, int keyLength)
    3. dataSize > 1
    4. Recommendation: use hash function result as key, but even 3 byte key return perfect results
	?. The data buffer will be overwritten.

*/

static unsigned char rol8(unsigned char x, int shift) { // 100 << 1 == 001
    shift %= 8;
    if (shift < 0)
        shift += 8;
    if (shift == 0)
        return x;
    return (unsigned char)((x << shift) | (x >> (8 - shift)));
}

void fcs_encrypt(unsigned char* buf, int bufSize, unsigned char* key, int keySize) {
    for (int round = 0; round<1; round++) {
    for (int i = 0; i<bufSize; ++i) {
        unsigned char i_key = key[i%keySize];
        unsigned char prev_byte = i>0 ? buf[i-1] : 0; // make it any early AND make addition keySize and bufSize
        unsigned char next_byte = bufSize > 1 ? buf[(i+1)%bufSize] : 0; // make it any post byte
        buf[i] ^= next_byte + prev_byte;

        unsigned int var_from_key = (key[0] | (i_key << 16)) + i;
        int rol_sign = key[0] % 2 == 0 ? -1 : 1;
        buf[i] = rol8(buf[i], rol_sign * var_from_key);

        int indexFromKey = key[(i+1)%keySize] + key[(i+2)%keySize];
        buf[i] += key[var_from_key%keySize] + indexFromKey - var_from_key; // add random byte from key and add indexFromKey var
        int op = indexFromKey % 4;
        if (op == 0) {
            buf[i] += i_key & key[(i+6)%keySize]; // add logic and of key[i] and [i+6]
        } else if (op == 1) {
            buf[i] -= bufSize > 1 ? buf[(i+1)%bufSize] : 0; // sub buf[i+1] or if its buf[i+1] sub 0b10101...
        } else if (op == 2) {
            buf[i] ^= key[i_key%keySize]; // xor with key[key[i]]
        } else if (op == 3) {
            // ignore
        }

        int randKeyIndex = key[0] + i_key;
        unsigned char operand = i_key & key[randKeyIndex % keySize];
        buf[i] ^= (key[var_from_key%keySize] ^ operand) ^ key[(randKeyIndex*3)%keySize];

        int index = (i_key*(bufSize/3))%bufSize;
        unsigned char temp = buf[i];
        buf[i] = buf[index] + randKeyIndex + index;
        buf[index] = temp - key[(randKeyIndex+21)%keySize];

        buf[i] += indexFromKey%bufSize == i ? 1 : buf[indexFromKey%bufSize];
        unsigned int ch1 = (i_key | (key[(i+3)%keySize] << 16)) * (bufSize/3);
        buf[ch1%bufSize] += ((ch1-1)%bufSize == i || (ch1-1)%bufSize < 0) ? 7 : buf[(ch1-1)%bufSize];
    }
    }
}

void fcs_decrypt(unsigned char* buf, int bufSize, unsigned char* key, int keySize) {
    for (int round = 0; round<1; round++) {
    for (int i = bufSize-1; i>=0; --i) {
        unsigned char i_key = key[i%keySize];
        unsigned int ch1 = (i_key | (key[(i+3)%keySize] << 16)) * (bufSize/3);
        buf[ch1%bufSize] -= ((ch1-1)%bufSize == i || (ch1-1)%bufSize < 0) ? 7 : buf[(ch1-1)%bufSize];
        int indexFromKey = key[(i+1)%keySize] + key[(i+2)%keySize];
        buf[i] -= indexFromKey%bufSize == i ? 1 : buf[indexFromKey%bufSize];
    	int index = (i_key*(bufSize/3))%bufSize;
        int var_from_key = (key[0] | (i_key << 16)) + i;
        unsigned char temp = buf[index];
        int randKeyIndex = key[0] + i_key;
        buf[index] = buf[i] - randKeyIndex - index;
        buf[i] = temp + key[(randKeyIndex+21)%keySize];

        unsigned char operand = i_key & key[randKeyIndex % keySize];
        buf[i] ^= (key[var_from_key%keySize] ^ operand) ^ key[(randKeyIndex*3)%keySize];

        int op = indexFromKey % 4;
        if (op == 0) { 
            buf[i] -= i_key & key[(i+6)%keySize]; // add logic and of key[i] and [i+6]
        } else if (op == 1) {
            buf[i] += bufSize > 1 ? buf[(i+1)%bufSize] : 0; // sub buf[i+1] or if its buf[i+1] sub 0b10101...
        } else if (op == 2) { 
            buf[i] ^= key[i_key%keySize]; // xor with key[key[i]]
        } else if (op == 3) { 
            // ignore
        }
        buf[i] -= key[var_from_key%keySize] + indexFromKey - var_from_key;
        int rol_sign = key[0] % 2 == 0 ? -1 : 1;
        buf[i] = rol8(buf[i], -rol_sign * var_from_key);

        unsigned char prev_byte = i>0 ? buf[i-1] : 0;
        unsigned char next_byte = bufSize > 1 ? buf[(i+1)%bufSize] : 0;
        buf[i] ^= next_byte + prev_byte;
    }
    }
}
