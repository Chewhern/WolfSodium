using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection.Emit;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class RSA
    {
        public static IntPtr InitRSA()
        {
            int RSAStructSize = RSALibrary.wc_RsaGetStructSize();

            Boolean IsEmptyRSAObj = true;
            IntPtr RSAObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyRSAObj, RSAStructSize);

            if (!IsEmptyRSAObj)
            {
                int result = RSALibrary.wc_RsaInitWithPtr(RSAObj);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RSAObj);
                    return RSAObj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static int GetHashType() 
        {
            return RSALibrary.Wolf_GetHashType_SHA256();
        }

        public static int GetMGFType() 
        {
            return RSALibrary.Wolf_GetMgfType_SHA256();
        }

        public static int GetCipherTextOrSignatureSize(IntPtr rsa_keyPtr) 
        {
            if (rsa_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: RSA key structure must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rsa_keyPtr);
            int OutputDataSize = RSALibrary.wc_RsaEncryptSize(rsa_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rsa_keyPtr);

            return OutputDataSize;
        }

        //add import via raw and sign + verify..
        public static IntPtr ImportRaw(IntPtr RSAObj, Byte[] Modulus, Byte[] Exponent, Byte[] D, Byte[] InverseQ, Byte[] P, Byte[] Q, Byte[] DP, Byte[] DQ) 
        {
            if(RSAObj == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: RSA object must not be null/empty");
            }
            if(Modulus == null || Modulus.Length==0) 
            {
                throw new ArgumentException("Error: Modulus must not be null/empty");
            }
            if (Exponent == null || Exponent.Length==0)
            {
                throw new ArgumentException("Error: Exponent must not be null/empty");
            }
            if (D == null || D.Length == 0)
            {
                throw new ArgumentException("Error: D must not be null/empty");
            }
            if (InverseQ == null || InverseQ.Length == 0)
            {
                throw new ArgumentException("Error: Inverse Q must not be null/empty");
            }
            if (P == null || P.Length == 0)
            {
                throw new ArgumentException("Error: P must not be null/empty");
            }
            if (Q == null || Q.Length == 0)
            {
                throw new ArgumentException("Error: Q must not be null/empty");
            }
            if (DP == null || DP.Length == 0)
            {
                throw new ArgumentException("Error: DP must not be null/empty");
            }
            if (DQ == null || DQ.Length == 0)
            {
                throw new ArgumentException("Error: DQ must not be null/empty");
            }

            IntPtr NewRSAObj = RSAObj;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(NewRSAObj);
            int result = RSALibrary.wc_RsaPrivateKeyDecodeRaw(Modulus, (UInt32)Modulus.Length, Exponent, (UInt32)Exponent.Length, D, (UInt32)D.Length, InverseQ, (UInt32)InverseQ.Length, P, (UInt32)P.Length, Q, (UInt32)Q.Length, DP, (UInt32)DP.Length, DQ, (UInt32)DQ.Length, NewRSAObj);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(NewRSAObj);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to import raw RSA parameters");
            }

            return NewRSAObj;
        }

        public static IntPtr ImportRaw(IntPtr RSAObj, IntPtr Modulus, UInt32 ModulusSize, IntPtr Exponent, UInt32 ExponentSize, IntPtr D, UInt32 DSize, IntPtr InverseQ, UInt32 InverseQSize, IntPtr P, UInt32 PSize, IntPtr Q, UInt32 QSize, IntPtr DP, UInt32 DPSize, IntPtr DQ, UInt32 DQSize)
        {
            if (RSAObj == IntPtr.Zero)
            {
                throw new ArgumentException("Error: RSA object must not be null/empty");
            }
            if (Modulus == IntPtr.Zero || ModulusSize == 0)
            {
                throw new ArgumentException("Error: Modulus must not be null/empty");
            }
            if (Exponent == IntPtr.Zero || ExponentSize == 0)
            {
                throw new ArgumentException("Error: Exponent must not be null/empty");
            }
            if (D == IntPtr.Zero || DSize == 0)
            {
                throw new ArgumentException("Error: D must not be null/empty");
            }
            if (InverseQ == IntPtr.Zero || InverseQSize == 0)
            {
                throw new ArgumentException("Error: Inverse Q must not be null/empty");
            }
            if (P == IntPtr.Zero || PSize == 0)
            {
                throw new ArgumentException("Error: P must not be null/empty");
            }
            if (Q == IntPtr.Zero || QSize == 0)
            {
                throw new ArgumentException("Error: Q must not be null/empty");
            }
            if (DP == IntPtr.Zero || DPSize == 0)
            {
                throw new ArgumentException("Error: DP must not be null/empty");
            }
            if (DQ == IntPtr.Zero || DQSize == 0)
            {
                throw new ArgumentException("Error: DQ must not be null/empty");
            }

            IntPtr NewRSAObj = RSAObj;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(NewRSAObj);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Modulus);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Exponent);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(D);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(InverseQ);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(P);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Q);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(DP);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(DQ);
            int result = RSALibrary.wc_RsaPrivateKeyDecodeRaw(Modulus, ModulusSize, Exponent, ExponentSize, D, DSize, InverseQ, InverseQSize, P, PSize, Q, QSize, DP, DPSize, DQ, DQSize, NewRSAObj);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Modulus);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Exponent);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(D);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(InverseQ);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(P);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Q);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(DP);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(DQ);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(NewRSAObj);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw RSA parameters");
            }

            return NewRSAObj;
        }

        public static Byte[] SignPSS(Byte[] Message, int hash_type, int mgf_type, IntPtr rsa_keyPtr, IntPtr rngPtr, int SaltLength = 32)
        {
            if (Message == null || Message.Length == 0)
                throw new ArgumentException("Error: Message must not be null/empty");

            if (rsa_keyPtr == IntPtr.Zero)
                throw new ArgumentException("Error: RSA key structure must not be null/empty");

            if (rngPtr == IntPtr.Zero)
                throw new ArgumentException("Error: RNG structure must not be null/empty");

            // wc_RsaPSS_Sign_ex expects the digest, not the original message.
            Byte[] Digest = SHA256.HashData(Message);

            Byte[] Signature = new Byte[GetCipherTextOrSignatureSize(rsa_keyPtr)];

            try
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rsa_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);

                int result = RSALibrary.wc_RsaPSS_Sign_ex(
                    Digest,
                    (UInt32)Digest.Length,
                    Signature,
                    (UInt32)Signature.Length,
                    hash_type,
                    mgf_type,
                    SaltLength,
                    rsa_keyPtr,
                    rngPtr);

                if (result != Signature.Length)
                {
                    throw new Exception(
                        $"Unable to sign with RSA-PSS; wolfSSL returned {result}");
                }

                return Signature;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Digest);

                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rsa_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);
            }
        }

        public static Byte[] VerifyPSS(Byte[] Signature, Byte[] Message, int hash_type, int mgf_type, IntPtr rsa_keyPtr, int SaltLength = 32)
        {
            if (Signature == null || Signature.Length == 0)
                throw new ArgumentException("Error: Signature must not be null/empty");

            if (rsa_keyPtr == IntPtr.Zero)
                throw new ArgumentException("Error: RSA key structure must not be null/empty");

            if (Message == null || Message.Length == 0)
                throw new ArgumentException("Error: Message must not be null/empty");

            if (Signature.Length != GetCipherTextOrSignatureSize(rsa_keyPtr))
                throw new ArgumentException("Error: Invalid RSA signature length");

            Byte[] Digest = SHA256.HashData(Message);
            Byte[] RecoveredDigest = new Byte[Digest.Length];

            try
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rsa_keyPtr);

                int result = RSALibrary.wc_RsaPSS_Verify_ex(
                    Signature,
                    (UInt32)Signature.Length,
                    RecoveredDigest,
                    (UInt32)RecoveredDigest.Length,
                    hash_type,
                    mgf_type,
                    SaltLength,
                    rsa_keyPtr);

                if (result != Digest.Length ||
                    !CryptographicOperations.FixedTimeEquals(Digest, RecoveredDigest))
                {
                    throw new CryptographicException(
                        $"RSA-PSS verification failed: {result}");
                }

                return Signature;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(Digest);
                CryptographicOperations.ZeroMemory(RecoveredDigest);

                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rsa_keyPtr);
            }
        }

        public static void FreeRSA(IntPtr RSAObj)
        {
            if (RSAObj == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: RSA object must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(RSAObj);
            int result = RSALibrary.wc_FreeRsaKey(RSAObj);
            if (result != 0) 
            {
                throw new Exception("Error: Unable to clear RSA object");
            }
            SodiumGuardedHeapAllocation.Sodium_Free(RSAObj);
        }
    }
}
