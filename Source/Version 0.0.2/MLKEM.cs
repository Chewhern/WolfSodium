using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class MLKEM
    {
        public enum MLKEMParam{
            WC_ML_KEM_512 = 0,
            WC_ML_KEM_768 = 1,
            WC_ML_KEM_1024 = 2
        };

        public static IntPtr InitMLKEM(MLKEMParam MyParam = MLKEMParam.WC_ML_KEM_768)
        {
            int MLKEMStructSize = MLKEMLibrary.wc_MlKemGetStructSize();

            Boolean IsEmptyMLKEMObj = true;
            IntPtr MLKEMObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyMLKEMObj, MLKEMStructSize);

            if (!IsEmptyMLKEMObj)
            {
                int result = MLKEMLibrary.wc_MlKemInitWithPtr(MLKEMObj, (int)MyParam);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEMObj);
                    return MLKEMObj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr MakeMLKEMKey(IntPtr MLKEM_keyPtr, IntPtr rngPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }
            IntPtr newMLKEM_keyPtr = MLKEM_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = MLKEMLibrary.wc_MlKemKey_MakeKey(newMLKEM_keyPtr, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to make a new MLKEM key");
            }

            return newMLKEM_keyPtr;
        }

        public static UInt32 GetCipherTextSize(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_CipherTextSize(MLKEM_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right cipher text size due to either null mlkemkey or referenced Size");
            }

            return Size;
        }

        public static UInt32 GetSharedSecretSize(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_SharedSecretSize(MLKEM_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right shared secret size due to either null mlkemkey or referenced Size");
            }

            return Size;
        }

        public static UInt32 GetPrivateKeySize(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_PrivateKeySize(MLKEM_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right private key size due to either null mlkemkey or referenced Size");
            }

            return Size;
        }

        public static UInt32 GetPublicKeySize(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_PublicKeySize(MLKEM_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right public key size due to either null mlkemkey or referenced Size");
            }

            return Size;
        }

        //Finish other functions..
        public static KEMEncapsulateBox EncapsulateSharedSecret(IntPtr MLKEM_keyPtr, IntPtr rngPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }

            Byte[] SharedSecret = new Byte[GetSharedSecretSize(MLKEM_keyPtr)];
            Byte[] CipherText = new Byte[GetCipherTextSize(MLKEM_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = MLKEMLibrary.wc_MlKemKey_Encapsulate(MLKEM_keyPtr, CipherText, SharedSecret, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to encapsulate shared secret with ml kem");
            }

            KEMEncapsulateBox MyBox = new KEMEncapsulateBox();
            MyBox.CipherText = CipherText;
            MyBox.SharedSecret = SharedSecret;
            MyBox.SharedSecretIntPtr = IntPtr.Zero;

            return MyBox;
        }

        public static KEMEncapsulateBox EncapsulateSharedSecretIntPtr(IntPtr MLKEM_keyPtr, IntPtr rngPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }

            Boolean IsEmptySharedSecret = true;
            IntPtr SharedSecret = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptySharedSecret, GetSharedSecretSize(MLKEM_keyPtr));
            Byte[] CipherText = new Byte[GetCipherTextSize(MLKEM_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = MLKEMLibrary.wc_MlKemKey_Encapsulate(MLKEM_keyPtr, CipherText, SharedSecret, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to encapsulate shared secret with ml kem");
            }

            KEMEncapsulateBox MyBox = new KEMEncapsulateBox();
            MyBox.CipherText = CipherText;
            MyBox.SharedSecret = new Byte[] { };
            if (!IsEmptySharedSecret)
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SharedSecret);
                MyBox.SharedSecretIntPtr = SharedSecret;
            }
            else
            {
                MyBox.SharedSecretIntPtr = IntPtr.Zero;
            }

            return MyBox;
        }

        public static Byte[] DecapsulateSharedSecret(IntPtr MLKEM_keyPtr, Byte[] CipherText)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (CipherText == null)
            {
                throw new ArgumentException("Error: Cipher text must not be null/empty");
            }

            if (CipherText.Length != GetCipherTextSize(MLKEM_keyPtr))
            {
                throw new ArgumentException("Error: Cipher text size doesn't match");
            }
            Byte[] SharedSecret = new Byte[GetSharedSecretSize(MLKEM_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_Decapsulate(MLKEM_keyPtr, SharedSecret, CipherText, (UInt32)CipherText.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: ML kem not able to decapsulate the encapsulated shared secret");
            }

            return SharedSecret;
        }

        public static IntPtr DecapsulateSharedSecretIntPtr(IntPtr MLKEM_keyPtr, Byte[] CipherText)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (CipherText == null)
            {
                throw new ArgumentException("Error: Cipher text must not be null/empty");
            }

            if (CipherText.Length != GetCipherTextSize(MLKEM_keyPtr))
            {
                throw new ArgumentException("Error: Cipher text size doesn't match");
            }
            Boolean IsEmptySharedSecret = true;
            IntPtr SharedSecret = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptySharedSecret, GetSharedSecretSize(MLKEM_keyPtr));

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_Decapsulate(MLKEM_keyPtr, SharedSecret, CipherText, (UInt32)CipherText.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Ml kem not able to decapsulate the encapsulated shared secret");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SharedSecret);

            return SharedSecret;
        }

        public static IntPtr ImportRawPrivateKey(IntPtr MLKEM_keyPtr, Byte[] RawPrivateKey)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (RawPrivateKey == null)
            {
                throw new ArgumentException("Error: Raw private key must not be null/empty");
            }
            if (RawPrivateKey.LongLength != GetPrivateKeySize(MLKEM_keyPtr))
            {
                throw new ArgumentException("Error: Raw private key length must be " + GetPrivateKeySize(MLKEM_keyPtr) + " bytes");
            }

            IntPtr newMLKEM_keyPtr = MLKEM_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_DecodePrivateKey(newMLKEM_keyPtr, RawPrivateKey, (UInt32)RawPrivateKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw private key");
            }

            return newMLKEM_keyPtr;
        }

        public static IntPtr ImportRawPrivateKey(IntPtr MLKEM_keyPtr, IntPtr RawPrivateKey, UInt32 RawPrivateKeyLength)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (RawPrivateKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Raw private key must not be null/empty");
            }

            IntPtr newMLKEM_keyPtr = MLKEM_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(RawPrivateKey);
            int result = MLKEMLibrary.wc_MlKemKey_DecodePrivateKey(newMLKEM_keyPtr, RawPrivateKey, RawPrivateKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLKEM_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPrivateKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw private key");
            }

            return newMLKEM_keyPtr;
        }

        public static IntPtr ImportRawPublicKey(IntPtr MLKEM_keyPtr, Byte[] RawPublicKey)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (RawPublicKey == null)
            {
                throw new ArgumentException("Error: Raw public key must not be null/empty");
            }

            IntPtr newMLKEM_keyPtr = MLKEM_keyPtr;

            if (RawPublicKey.LongLength != GetPublicKeySize(newMLKEM_keyPtr))
            {
                throw new ArgumentException("Error: Raw public key length must be " + GetPublicKeySize(newMLKEM_keyPtr) + " bytes");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_DecodePublicKey(newMLKEM_keyPtr, RawPublicKey, (UInt32)RawPublicKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw public key");
            }

            return newMLKEM_keyPtr;
        }

        public static IntPtr ImportRawPublicKey(IntPtr MLKEM_keyPtr, IntPtr RawPublicKey, UInt32 RawPublicKeyLength)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }
            if (RawPublicKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Raw public key must not be null/empty");
            }

            IntPtr newFrodo_keyPtr = MLKEM_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(RawPublicKey);
            int result = MLKEMLibrary.wc_MlKemKey_DecodePublicKey(newFrodo_keyPtr, RawPublicKey, RawPublicKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPublicKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw public key");
            }

            return newFrodo_keyPtr;
        }

        public static Byte[] ExportRawPrivateKey(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            Byte[] RawPrivateKey = new Byte[GetPrivateKeySize(MLKEM_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_EncodePrivateKey(MLKEM_keyPtr, RawPrivateKey, (UInt32)RawPrivateKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export raw private key");
            }

            return RawPrivateKey;
        }

        public static IntPtr ExportRawPrivateKeyIntPtr(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            Boolean IsRawPrivateKeyEmpty = true;
            IntPtr RawPrivateKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsRawPrivateKeyEmpty, GetPrivateKeySize(MLKEM_keyPtr));

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            if (!IsRawPrivateKeyEmpty)
            {
                int result = MLKEMLibrary.wc_MlKemKey_EncodePrivateKey(MLKEM_keyPtr, RawPrivateKey, GetPrivateKeySize(MLKEM_keyPtr));
                if (result != 0)
                {
                    throw new Exception("Error: Unable to export raw private key");
                }
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPrivateKey);
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);


            if (IsRawPrivateKeyEmpty)
            {
                return IntPtr.Zero;
            }
            else
            {
                return RawPrivateKey;
            }
        }

        public static Byte[] ExportRawPublicKey(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            Byte[] RawPublicKey = new Byte[GetPublicKeySize(MLKEM_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_EncodePublicKey(MLKEM_keyPtr, RawPublicKey, (UInt32)RawPublicKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export raw public key");
            }

            return RawPublicKey;
        }

        public static IntPtr ExportRawPublicKeyIntPtr(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key ptr must not be null/empty");
            }

            Boolean IsRawPublicKeyEmpty = true;
            IntPtr RawPublicKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsRawPublicKeyEmpty, GetPublicKeySize(MLKEM_keyPtr));

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            if (!IsRawPublicKeyEmpty)
            {
                int result = MLKEMLibrary.wc_MlKemKey_EncodePublicKey(MLKEM_keyPtr, RawPublicKey, GetPublicKeySize(MLKEM_keyPtr));
                if (result != 0)
                {
                    throw new Exception("Error: Unable to export raw public key");
                }
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPublicKey);
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLKEM_keyPtr);


            if (IsRawPublicKeyEmpty)
            {
                return IntPtr.Zero;
            }
            else
            {
                return RawPublicKey;
            }
        }

        public static WSKeyPair MakeKeyPair(IntPtr MLKEM_keyPtr)
        {
            IntPtr PrivateKey = ExportRawPrivateKeyIntPtr(MLKEM_keyPtr);
            IntPtr PublicKey = ExportRawPublicKeyIntPtr(MLKEM_keyPtr);

            return new WSKeyPair(PrivateKey, (int)GetPrivateKeySize(MLKEM_keyPtr), PublicKey, (int)GetPublicKeySize(MLKEM_keyPtr));
        }

        public static WSRevampedKeyPair MakeRevampedKeyPair(IntPtr MLKEM_keyPtr)
        {
            Byte[] PrivateKey = ExportRawPrivateKey(MLKEM_keyPtr);
            Byte[] PublicKey = ExportRawPublicKey(MLKEM_keyPtr);

            return new WSRevampedKeyPair(PublicKey, PrivateKey);
        }

        public static void FreeMLKEM(IntPtr MLKEM_keyPtr)
        {
            if (MLKEM_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLKEM key structure must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLKEM_keyPtr);
            int result = MLKEMLibrary.wc_MlKemKey_Free(MLKEM_keyPtr);
            if (result != 0)
            {
                throw new Exception("Error: Unable to clear MLKEM key structure");
            }
            SodiumGuardedHeapAllocation.Sodium_Free(MLKEM_keyPtr);
        }
    }
}
