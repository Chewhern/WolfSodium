# WolfSodium
Exposing necessary PQC and other applicable algorithms from WolfSSL. It'll also inherit the memory security functions/features from ASodium.

**Kindly treat the version as experimental for the time being.**

## Using WolfSodium
When you come across this SDK/ABI, you most likely are looking for security engineering focused hardened wolfssl/cryptography functions.

The observable results from doing the **tests** on their structures (on Linux/Windows) somehow did confused me.

I hope that this explains why I don't leave most of the cryptography functions with no **ClearKey** parameters.

To use this with fewer operational failure while maximizing security.

Always initialize wolfssl and libsodium before you start any cryptography operations.

No matter you use **IntPtr** or **Byte[]** to import keys into the relevant **sodium_malloc** protected **wolfssl**'s cryptography structure.

Kindly make sure that you clear those keys using libsodium's guardedheapallocations or sodium_memzero immediately after the keys were finished in using.

Then followed with the hardened ```*Free``` provided for each wolfssl's cryptography functions. 
