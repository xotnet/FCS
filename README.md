Symmetric encryption algorithm

How encryption methods are looks like:
|Step|Bits|
|----|----|
|Input|11100010|
|Bits_Rot_L|**10** 1000 **11**|
|Key mask|10100011<br>00010001<br>**10110010**|
|Random swap|10010**101**|
|Add changed key bits|10010101<br>10111000<br>**01001101**|
|+ Random data part|01001101<br>01100010<br>**10101111**|
|Repeat 16 times in loop| |

```Hello world! -> ЩJ╕°w;╬`м▼Х♫```


**Lib usage**
  1. Encrypt: **fcsEncrypt**(char* **data**, char* **key**, int **dataLength**, int **keyLength**)
  2. Decrypt: **fcsDecrypt**(char* **data**, char* **key**, int **dataLength**, int **keyLength**)

[Download library header](https://github.com/xotnet/FCS/releases/latest/download/fcs.h)
