/*

 Lib usage /
	1. Encrypt: fcsEncrypt(char* data, char* key, int dataLength, int keyLength)
	2. Decrypt: fcsDecrypt(char* data, char* key, int dataLength, int keyLength)
	?. The data buffer will be overwritten.

*/

oid fcsEncrypt(char* buf, int bufSize, char* key, int keySize) {
        for (int i = 0; i<bufSize; ++i) {
                int keyExponent = (key[0] | (key[i%keySize] << 16)) + i;
                if (keyExponent < 0) {
                        keyExponent *= -1;
                }

                int indexFromKey = key[(i+1)%keySize] + key[(i+2)%keySize];
                buf[i] += key[keyExponent%keySize] + indexFromKey - keyExponent;

                int randKeyIndex = key[0] * key[i%keySize] + buf[(indexFromKey+7)%bufSize];
                char operand = key[i%keySize] & key[randKeyIndex % keySize];
                buf[i] ^= key[keyExponent%keySize] ^ operand;

                /*int index = key[i%keySize]%bufSize;
                char temp = buf[i];
                buf[i] = buf[index];
                buf[index] = temp;*/
        }
        for (int i = 0; i<bufSize; ++i) {
                int index = key[i%keySize] * key[(i+3)%keySize];
                buf[index%bufSize] += index + buf[(index+1)%bufSize];
        }
}

void fcsDecrypt(char* buf, int bufSize, char* key, int keySize) {
        for (int i = bufSize-1; i>=0; --i) {
                int index = key[i%keySize] * key[(i+3)%keySize];
                buf[index%bufSize] -= index + buf[(index+1)%bufSize];
        }
        for (int i = bufSize-1; i>=0; --i) {
                /*int index = key[i%keySize]%bufSize;
                char temp = buf[index];
                buf[index] = buf[i];
                buf[i] = temp;*/

                int indexFromKey = key[(i+1)%keySize] + key[(i+2)%keySize];
                int keyExponent = (key[0] | (key[i%keySize] << 16)) + i;
                if (keyExponent < 0) {
                        keyExponent *= -1;
                }

                int randKeyIndex = key[0] * key[i%keySize] + buf[(indexFromKey+7)%bufSize];
                char operand = key[i%keySize] & key[randKeyIndex % keySize];
                buf[i] ^= key[keyExponent%keySize] ^ operand;
                buf[i] -= key[keyExponent%keySize] + indexFromKey - keyExponent;
        }
}
