# WolfSodium

WolfSodium exposes selected post-quantum cryptography (PQC) and other applicable cryptographic algorithms from wolfSSL/wolfCrypt through a C#-accessible SDK/ABI.

It also inherits and integrates memory-security functions and features from ASodium, providing hardened memory-management capabilities for cryptographic operations.

**Please treat this project as experimental for the time being.**

The API, implementation, and behaviour may change as development and testing continue.

## Using WolfSodium

When you come across this SDK/ABI, you are most likely looking for security-engineering-focused, hardened wolfSSL/wolfCrypt cryptographic functions with additional memory-security capabilities.

The observable results from testing wolfSSL's cryptographic structures on Linux and Windows have sometimes been confusing. This is one of the reasons why most cryptographic functions do not expose a `ClearKey` parameter.

The intention is to reduce operational failures while maximizing security through explicit memory-management practices.

### Initialization

Always initialize the required wolfSSL/wolfCrypt and libsodium components before performing cryptographic operations.

Follow the initialization requirements of the specific APIs being used.

### Key Import and Memory Management

Regardless of whether you use `IntPtr` or `Byte[]` to import keys, make sure that the key material is copied into the relevant wolfSSL/wolfCrypt cryptographic structures allocated using libsodium's `sodium_malloc`-based guarded-memory facilities, where supported.

**Always securely clear key material immediately after it is no longer needed.**

Depending on the memory allocation and data type, use the appropriate ASodium guarded-memory allocation functions or `sodium_memzero` to clear sensitive material.

For managed `Byte[]` inputs, remember that the original managed buffer is separate from the native guarded-memory allocation. Clear the managed buffer separately when it is no longer needed.

After clearing the relevant key material, release the cryptographic structures using the corresponding hardened `*Free` functions provided by WolfSodium.

The intended usage sequence is:

1. Initialize the required cryptographic libraries.
2. Allocate the relevant cryptographic structures.
3. Import or generate key material.
4. Perform the required cryptographic operations.
5. Securely clear key material when it is no longer needed.
6. Release the cryptographic structures using their corresponding hardened `*Free` functions.

**Do not assume that freeing a cryptographic structure automatically clears every external copy of its key material.** Manage the lifetime of imported buffers and exported key material separately.

## Licensing

WolfSodium integrates with wolfSSL/wolfCrypt, which is distributed under GPLv3 for open-source use, with a separate commercial licensing option.

Although WolfSodium contains its own C# wrapper and memory-management implementation, distributing it together with wolfSSL/wolfCrypt may introduce additional licensing obligations under the applicable wolfSSL license.

For this reason, the current combined distribution is intended for projects that can comply with the applicable licensing requirements.

WolfSodium's own licensing terms apply only to its original code and contributions. They do not replace, override, or grant exemptions from the licenses of wolfSSL/wolfCrypt, ASodium, or other third-party dependencies.

### Rights Granted (WolfSodium Original Code Only)

WolfSodium's original C# wrapper code and contributions are intended to be usable independently under the permissions granted by their respective copyright holders.

Using the original, unmodified WolfSodium wrapper code does not, by itself, impose GPLv3 obligations on users solely by virtue of using WolfSodium's original code.

However, this permission applies exclusively to WolfSodium's original code. It does not exempt users from any licensing obligations applicable to wolfSSL/wolfCrypt.

Users remain responsible for ensuring that their chosen method of incorporating, linking, combining, or distributing these components complies with the applicable third-party licenses.

### Proprietary Application Usage

If you intend to incorporate WolfSodium and its wolfSSL/wolfCrypt dependencies into a proprietary application, obtain the appropriate commercial licensing arrangement from wolfSSL before incorporating or distributing the relevant components.

Please contact [wolfSSL](https://www.wolfssl.com/license/) to discuss the licensing requirements and commercial licensing arrangements for your intended use.

## Disclaimer

WolfSodium is an experimental security-engineering project.

Although it incorporates guarded-memory allocation and memory-protection mechanisms, these features should not be interpreted as a guarantee that every cryptographic operation, application, or deployment is completely secure.

Users are responsible for evaluating the implementation, managing sensitive key material, following the relevant cryptographic library requirements, and conducting their own security testing before using WolfSodium in any security-sensitive environment.
