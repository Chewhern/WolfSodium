using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class FrodoKEM
    {
        //The enum was copied from wolfssl..
        [Flags]
        public enum FrodoKemType : int
        {
            /* Base parameter sets */
            WC_FRODOKEM_640 = 0,
            WC_FRODOKEM_976 = 1,
            WC_FRODOKEM_1344 = 2,

            /* Modifier bits OR'd with a base parameter set to form a key type */
            FRODOKEM_AES = 0x10,
            FRODOKEM_EPHEMERAL = 0x20,

            /* Mask to extract the base parameter set from a type */
            FRODOKEM_BASE_MASK = 0x0F,

            /* Explicit named types: FrodoKEM (standard, salted) */
            WC_FRODOKEM_640_SHAKE = WC_FRODOKEM_640,
            WC_FRODOKEM_976_SHAKE = WC_FRODOKEM_976,
            WC_FRODOKEM_1344_SHAKE = WC_FRODOKEM_1344,
            WC_FRODOKEM_640_AES = WC_FRODOKEM_640 | FRODOKEM_AES,
            WC_FRODOKEM_976_AES = WC_FRODOKEM_976 | FRODOKEM_AES,
            WC_FRODOKEM_1344_AES = WC_FRODOKEM_1344 | FRODOKEM_AES,

            /* Explicit named types: eFrodoKEM (ephemeral) */
            WC_EFRODOKEM_640_SHAKE = WC_FRODOKEM_640 | FRODOKEM_EPHEMERAL,
            WC_EFRODOKEM_976_SHAKE = WC_FRODOKEM_976 | FRODOKEM_EPHEMERAL,
            WC_EFRODOKEM_1344_SHAKE = WC_FRODOKEM_1344 | FRODOKEM_EPHEMERAL,
            WC_EFRODOKEM_640_AES = WC_EFRODOKEM_640_SHAKE | FRODOKEM_AES,
            WC_EFRODOKEM_976_AES = WC_EFRODOKEM_976_SHAKE | FRODOKEM_AES,
            WC_EFRODOKEM_1344_AES = WC_EFRODOKEM_1344_SHAKE | FRODOKEM_AES,

            /* Flags indicating what is stored in a key */
            FRODOKEM_FLAG_PRIV_SET = 0x0001,
            FRODOKEM_FLAG_PUB_SET = 0x0002,
            FRODOKEM_FLAG_BOTH_SET = 0x0003,
            FRODOKEM_FLAG_PKH_SET = 0x0004
        }

        public static IntPtr InitFrodoKEM(FrodoKemType type = FrodoKemType.WC_FRODOKEM_640_SHAKE)
        {
            int FrodoKEMStructSize = FrodoKEMLibrary.wc_FrodoKemGetStructSize();

            Boolean IsEmptyFrodoKEMObj = true;
            IntPtr FrodoKEMObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyFrodoKEMObj, FrodoKEMStructSize);

            if (!IsEmptyFrodoKEMObj)
            {
                int result = FrodoKEMLibrary.wc_FrodoKemInitWithPtr(FrodoKEMObj,(int)type);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(FrodoKEMObj);
                    return FrodoKEMObj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr MakeFrodoKEMKey(IntPtr Frodo_keyPtr, IntPtr rngPtr) 
        {
            if(Frodo_keyPtr == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if(rngPtr == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }
            IntPtr newFrodo_keyPtr = Frodo_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_MakeKey(newFrodo_keyPtr, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to make a new frodo kem key");
            }

            return newFrodo_keyPtr;
        }

        public static UInt32 GetCipherTextSize(IntPtr Frodo_keyPtr) 
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_CipherTextSize(Frodo_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to retrieve the right cipher text size due to either null frodokey or referenced Size");
            }

            return Size;
        }

        public static UInt32 GetSharedSecretSize(IntPtr Frodo_keyPtr) 
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_SharedSecretSize(Frodo_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right shared secret size due to either null frodokey or referenced Size");
            }

            return Size;
        }

        public static UInt32 GetPrivateKeySize(IntPtr Frodo_keyPtr) 
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_PrivateKeySize(Frodo_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right private key size due to either null frodokey or referenced Size");
            }

            return Size;
        }

        public static UInt32 GetPublicKeySize(IntPtr Frodo_keyPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            UInt32 Size = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_PublicKeySize(Frodo_keyPtr, ref Size);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to retrieve the right public key size due to either null frodokey or referenced Size");
            }

            return Size;
        }

        //Finish other functions..
        public static KEMEncapsulateBox EncapsulateSharedSecret(IntPtr Frodo_keyPtr, IntPtr rngPtr) 
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }

            Byte[] SharedSecret = new Byte[GetSharedSecretSize(Frodo_keyPtr)];
            Byte[] CipherText = new Byte[GetCipherTextSize(Frodo_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_Encapsulate(Frodo_keyPtr, CipherText, SharedSecret, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to encapsulate shared secret with frodo kem");
            }

            KEMEncapsulateBox MyBox = new KEMEncapsulateBox();
            MyBox.CipherText = CipherText;
            MyBox.SharedSecret = SharedSecret;
            MyBox.SharedSecretIntPtr = IntPtr.Zero;

            return MyBox;
        }

        public static KEMEncapsulateBox EncapsulateSharedSecretIntPtr(IntPtr Frodo_keyPtr, IntPtr rngPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }

            Boolean IsEmptySharedSecret = true;
            IntPtr SharedSecret = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptySharedSecret, GetSharedSecretSize(Frodo_keyPtr));
            Byte[] CipherText = new Byte[GetCipherTextSize(Frodo_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_Encapsulate(Frodo_keyPtr, CipherText, SharedSecret, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to encapsulate shared secret with frodo kem");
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

        public static Byte[] DecapsulateSharedSecret(IntPtr Frodo_keyPtr, Byte[] CipherText) 
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (CipherText == null) 
            {
                throw new ArgumentException("Error: Cipher text must not be null/empty");
            }

            if (CipherText.Length != GetCipherTextSize(Frodo_keyPtr))
            {
                throw new ArgumentException("Error: Cipher text size doesn't match");
            }
            Byte[] SharedSecret = new Byte[GetSharedSecretSize(Frodo_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_Decapsulate(Frodo_keyPtr, SharedSecret, CipherText, (UInt32)CipherText.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Frodo kem not able to decapsulate the encapsulated shared secret");
            }

            return SharedSecret;
        }

        public static IntPtr DecapsulateSharedSecretIntPtr(IntPtr Frodo_keyPtr, Byte[] CipherText)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (CipherText == null)
            {
                throw new ArgumentException("Error: Cipher text must not be null/empty");
            }

            if (CipherText.Length != GetCipherTextSize(Frodo_keyPtr))
            {
                throw new ArgumentException("Error: Cipher text size doesn't match");
            }
            Boolean IsEmptySharedSecret = true;
            IntPtr SharedSecret = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptySharedSecret, GetSharedSecretSize(Frodo_keyPtr));

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_Decapsulate(Frodo_keyPtr, SharedSecret, CipherText, (UInt32)CipherText.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Frodo kem not able to decapsulate the encapsulated shared secret");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SharedSecret);

            return SharedSecret;
        }

        public static IntPtr ImportSerializedPrivateKey(IntPtr Frodo_keyPtr, Byte[] SerializedPrivateKey) 
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (SerializedPrivateKey == null) 
            {
                throw new ArgumentException("Error: Serialized private key must not be null/empty");
            }
            if (SerializedPrivateKey.LongLength != GetPrivateKeySize(Frodo_keyPtr))
            {
                throw new ArgumentException("Error: Serialized private key length must be " + GetPrivateKeySize(Frodo_keyPtr) + " bytes");
            }

            IntPtr newFrodo_keyPtr = Frodo_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newFrodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_DecodePrivateKey(newFrodo_keyPtr, SerializedPrivateKey, (UInt32)SerializedPrivateKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newFrodo_keyPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to import serialized private key");
            }

            return newFrodo_keyPtr;
        }

        public static IntPtr ImportSerializedPrivateKey(IntPtr Frodo_keyPtr, IntPtr SerializedPrivateKey, UInt32 SerializedPrivateKeyLength)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (SerializedPrivateKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Serialized private key must not be null/empty");
            }

            IntPtr newFrodo_keyPtr = Frodo_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SerializedPrivateKey);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_DecodePrivateKey(newFrodo_keyPtr, SerializedPrivateKey, SerializedPrivateKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SerializedPrivateKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import serialized private key");
            }

            return newFrodo_keyPtr;
        }

        public static IntPtr ImportSerializedPublicKey(IntPtr Frodo_keyPtr, Byte[] SerializedPublicKey)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (SerializedPublicKey == null)
            {
                throw new ArgumentException("Error: Serialized public key must not be null/empty");
            }

            IntPtr newFrodo_keyPtr = Frodo_keyPtr;

            if (SerializedPublicKey.LongLength != GetPublicKeySize(newFrodo_keyPtr))
            {
                throw new ArgumentException("Error: Serialized public key length must be " + GetPublicKeySize(newFrodo_keyPtr) + " bytes");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newFrodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_DecodePublicKey(newFrodo_keyPtr, SerializedPublicKey, (UInt32)SerializedPublicKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newFrodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import serialized public key");
            }

            return newFrodo_keyPtr;
        }

        public static IntPtr ImportSerializedPublicKey(IntPtr Frodo_keyPtr, IntPtr SerializedPublicKey, UInt32 SerializedPublicKeyLength)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }
            if (SerializedPublicKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Serialized public key must not be null/empty");
            }

            IntPtr newFrodo_keyPtr = Frodo_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SerializedPublicKey);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_DecodePublicKey(newFrodo_keyPtr, SerializedPublicKey, SerializedPublicKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newFrodo_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SerializedPublicKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import serialized public key");
            }

            return newFrodo_keyPtr;
        }

        public static Byte[] ExportSerializedPrivateKey(IntPtr Frodo_keyPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            Byte[] SerializedPrivateKey = new Byte[GetPrivateKeySize(Frodo_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_EncodePrivateKey(Frodo_keyPtr, SerializedPrivateKey, (UInt32)SerializedPrivateKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export serialized private key");
            }

            return SerializedPrivateKey;
        }

        public static IntPtr ExportSerializedPrivateKeyIntPtr(IntPtr Frodo_keyPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            Boolean IsSerializedPrivateKeyEmpty = true;
            IntPtr SerializedPrivateKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsSerializedPrivateKeyEmpty, GetPrivateKeySize(Frodo_keyPtr));

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            if (!IsSerializedPrivateKeyEmpty) 
            {
                int result = FrodoKEMLibrary.wc_FrodoKemKey_EncodePrivateKey(Frodo_keyPtr, SerializedPrivateKey, GetPrivateKeySize(Frodo_keyPtr));
                if (result != 0)
                {
                    throw new Exception("Error: Unable to export serialized private key");
                }
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SerializedPrivateKey);
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);


            if (IsSerializedPrivateKeyEmpty) 
            {
                return IntPtr.Zero;
            }
            else 
            {
                return SerializedPrivateKey;
            }
        }

        public static Byte[] ExportSerializedPublicKey(IntPtr Frodo_keyPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }


            Byte[] SerializedPublicKey = new Byte[GetPublicKeySize(Frodo_keyPtr)];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_EncodePublicKey(Frodo_keyPtr, SerializedPublicKey, (UInt32)SerializedPublicKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export serialized public key");
            }

            return SerializedPublicKey;
        }

        public static IntPtr ExportSerializedPublicKeyIntPtr(IntPtr Frodo_keyPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key ptr must not be null/empty");
            }

            Boolean IsSerializedPublicKeyEmpty = true;
            IntPtr SerializedPublicKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsSerializedPublicKeyEmpty, GetPublicKeySize(Frodo_keyPtr));

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            if (!IsSerializedPublicKeyEmpty)
            {
                int result = FrodoKEMLibrary.wc_FrodoKemKey_EncodePublicKey(Frodo_keyPtr, SerializedPublicKey, GetPublicKeySize(Frodo_keyPtr));
                if (result != 0)
                {
                    throw new Exception("Error: Unable to export serialized public key");
                }
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SerializedPublicKey);
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Frodo_keyPtr);


            if (IsSerializedPublicKeyEmpty)
            {
                return IntPtr.Zero;
            }
            else
            {
                return SerializedPublicKey;
            }
        }

        public static WSKeyPair MakeKeyPair(IntPtr Frodo_keyPtr)
        {
            IntPtr PrivateKey = ExportSerializedPrivateKeyIntPtr(Frodo_keyPtr);
            IntPtr PublicKey = ExportSerializedPublicKeyIntPtr(Frodo_keyPtr);

            return new WSKeyPair(PrivateKey, (int)GetPrivateKeySize(Frodo_keyPtr), PublicKey, (int)GetPublicKeySize(Frodo_keyPtr));
        }

        public static WSRevampedKeyPair MakeRevampedKeyPair(IntPtr Frodo_keyPtr)
        {
            Byte[] PrivateKey = ExportSerializedPrivateKey(Frodo_keyPtr);
            Byte[] PublicKey = ExportSerializedPublicKey(Frodo_keyPtr);

            return new WSRevampedKeyPair(PublicKey, PrivateKey);
        }

        public static void FreeFrodoKEM(IntPtr Frodo_keyPtr)
        {
            if (Frodo_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Frodo key structure must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Frodo_keyPtr);
            int result = FrodoKEMLibrary.wc_FrodoKemKey_Free(Frodo_keyPtr);
            if (result != 0)
            {
                throw new Exception("Error: Unable to clear Frodo key structure");
            }
            SodiumGuardedHeapAllocation.Sodium_Free(Frodo_keyPtr);
        }
    }
}
