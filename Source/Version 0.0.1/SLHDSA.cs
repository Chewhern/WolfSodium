using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class SLHDSA
    {
        //Use S for lower computational power devices
        //Use F for devices that have better storage capabilities
        public enum SlhDsaParam
        {
            SLHDSA_SHAKE128S = 0,   /* SLH-DSA SHAKE128s */
            SLHDSA_SHAKE128F = 1,   /* SLH-DSA SHAKE128f */
            SLHDSA_SHAKE192S = 2,   /* SLH-DSA SHAKE192s */
            SLHDSA_SHAKE192F = 3,   /* SLH-DSA SHAKE192f */
            SLHDSA_SHAKE256S = 4,   /* SLH-DSA SHAKE256s */
            SLHDSA_SHAKE256F = 5   /* SLH-DSA SHAKE256f */
        };

        public static IntPtr InitSLHDSA(SlhDsaParam MyParam = SlhDsaParam.SLHDSA_SHAKE256F)
        {
            int SLHDSAStructSize = SLHDSALibrary.wc_SlhDsaGetStructSize();

            Boolean IsEmptySLHDSAObj = true;
            IntPtr SLHDSAObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptySLHDSAObj, SLHDSAStructSize);

            if (!IsEmptySLHDSAObj)
            {
                int result = SLHDSALibrary.wc_SlhDsaInitWithPtr(SLHDSAObj, (int)MyParam);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSAObj);
                    return SLHDSAObj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr MakeSLHDSAKey(IntPtr SLHDSA_keyPtr, IntPtr rngPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rng Ptr must not be null/empty");
            }
            IntPtr newSLHDSA_keyPtr = SLHDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newSLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_MakeKey(newSLHDSA_keyPtr, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newSLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to make a new SLHDSA key");
            }

            return newSLHDSA_keyPtr;
        }

        public static int GetRawPrivateKeySize(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_PrivateSize(SLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);

            if (result <= 0)
            {
                throw new Exception("Error: SLHDSA had not been properly initialized and generated..");
            }

            return result;
        }

        public static int GetRawPublicKeySize(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_PublicSize(SLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);

            if (result <= 0)
            {
                throw new Exception("Error: SLHDSA had not been properly initialized and generated..");
            }

            return result;
        }

        public static int GetSignatureSize(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_SigSize(SLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);

            if (result <= 0)
            {
                throw new Exception("Error: SLHDSA had not been properly initialized and generated..");
            }

            return result;
        }

        public static Byte[] SignDetached(IntPtr SLHDSA_keyPtr, Byte[] Context, Byte ContextLength, Byte[] Message, UInt32 MessageLength, IntPtr rngPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: RNG pointer must not be null/empty");
            }
            if (Context != null && Context.Length > 255)
            {
                throw new ArgumentException("Error: Context must not be more than 255 bytes");
            }
            if (Message == null)
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if (Message.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Message length must not be greater than " + UInt32.MaxValue + " bytes");
            }

            Byte[] Signature = new Byte[GetSignatureSize(SLHDSA_keyPtr)];
            UInt32 SignatureLength = (UInt32)Signature.Length;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_Sign(SLHDSA_keyPtr, Context, ContextLength, Message, MessageLength, Signature, ref SignatureLength,rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0 || SignatureLength != (UInt32)Signature.Length)
            {
                throw new Exception("Error: Unable to sign with SLHDSA");
            }

            return Signature;
        }

        public static Byte[] Sign(IntPtr SLHDSA_keyPtr, Byte[] Context, Byte ContextLength, Byte[] Message, UInt32 MessageLength, IntPtr rngPtr)
        {
            Byte[] Signature = SignDetached(SLHDSA_keyPtr, Context, ContextLength, Message, MessageLength, rngPtr);

            return Signature.Concat(Message).ToArray();
        }

        public static Boolean VerifyDetached(IntPtr SLHDSA_keyPtr, Byte[] Context, UInt32 ContextLength, Byte[] Message, UInt32 MessageLength, Byte[] Signature, UInt32 SignatureLength)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key must not be null/empty");
            }
            if (Context != null && Context.Length > 255)
            {
                throw new ArgumentException("Error: Context must not be more than 255 bytes");
            }
            if (Message == null)
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if (Message.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Message length must not be greater than " + UInt32.MaxValue + " bytes");
            }
            if (Signature == null)
            {
                throw new ArgumentException("Error: Signature must not be null/empty");
            }
            if (Signature.Length != GetSignatureSize(SLHDSA_keyPtr))
            {
                throw new ArgumentException("Error: Signature size must be equal to " + GetSignatureSize(SLHDSA_keyPtr) + " bytes in length");
            }
            if (Signature.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Signature length must not be greater than " + UInt32.MaxValue + " bytes");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            int result;
            try { result = SLHDSALibrary.wc_SlhDsaKey_Verify(SLHDSA_keyPtr, Context, ContextLength, Message, MessageLength, Signature, SignatureLength); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr); }
            return result == 0;
        }

        public static Boolean Verify(IntPtr SLHDSA_keyPtr, Byte[] SignatureMessage, Byte[] Context, UInt32 ContextLength)
        {
            if (SignatureMessage == null)
            {
                throw new ArgumentException("Error: Signature Message must not be null");
            }
            if (SignatureMessage.LongLength <= GetSignatureSize(SLHDSA_keyPtr))
            {
                throw new ArgumentException("Error: Signature message is invalid");
            }

            Byte[] Signature = new Byte[GetSignatureSize(SLHDSA_keyPtr)];
            Byte[] Message = new Byte[SignatureMessage.LongLength - Signature.LongLength];

            Buffer.BlockCopy(SignatureMessage, 0, Signature, 0, Signature.Length);
            Buffer.BlockCopy(SignatureMessage, Signature.Length, Message, 0, Message.Length);

            return VerifyDetached(SLHDSA_keyPtr, Context, (UInt32)ContextLength, Message, (UInt32)Message.LongLength, Signature, (UInt32)Signature.LongLength);
        }

        public static IntPtr ImportRawPrivateKey(IntPtr SLHDSA_keyPtr, Byte[] RawPrivateKey)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }
            if (RawPrivateKey == null)
            {
                throw new ArgumentException("Error: Raw private key must not be null/empty");
            }
            if (RawPrivateKey.LongLength != GetRawPrivateKeySize(SLHDSA_keyPtr))
            {
                throw new ArgumentException("Error: Raw private key length must be " + GetRawPrivateKeySize(SLHDSA_keyPtr) + " bytes");
            }

            IntPtr newSLHDSA_keyPtr = SLHDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newSLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_ImportPrivate(newSLHDSA_keyPtr, RawPrivateKey, (UInt32)RawPrivateKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newSLHDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw private key");
            }

            return newSLHDSA_keyPtr;
        }

        public static IntPtr ImportRawPrivateKey(IntPtr SLHDSA_keyPtr, IntPtr RawPrivateKey, UInt32 RawPrivateKeyLength)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }
            if (RawPrivateKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Raw private key must not be null/empty");
            }

            IntPtr newSLHDSA_keyPtr = SLHDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newSLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(RawPrivateKey);
            int result = SLHDSALibrary.wc_SlhDsaKey_ImportPrivate(newSLHDSA_keyPtr, RawPrivateKey, RawPrivateKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newSLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPrivateKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw private key");
            }

            return newSLHDSA_keyPtr;
        }

        public static IntPtr ImportRawPublicKey(IntPtr SLHDSA_keyPtr, Byte[] RawPublicKey)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }
            if (RawPublicKey == null)
            {
                throw new ArgumentException("Error: Raw public key must not be null/empty");
            }

            IntPtr newSLHDSA_keyPtr = SLHDSA_keyPtr;

            if (RawPublicKey.LongLength != GetRawPublicKeySize(newSLHDSA_keyPtr))
            {
                throw new ArgumentException("Error: Raw public key length must be " + GetRawPublicKeySize(newSLHDSA_keyPtr) + " bytes");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newSLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_ImportPublic(newSLHDSA_keyPtr, RawPublicKey, (UInt32)RawPublicKey.LongLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newSLHDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw public key");
            }

            return newSLHDSA_keyPtr;
        }

        public static IntPtr ImportRawPublicKey(IntPtr SLHDSA_keyPtr, IntPtr RawPublicKey, UInt32 RawPublicKeyLength)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }
            if (RawPublicKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Raw public key must not be null/empty");
            }

            IntPtr newSLHDSA_keyPtr = SLHDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newSLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(RawPublicKey);
            int result = SLHDSALibrary.wc_SlhDsaKey_ImportPublic(newSLHDSA_keyPtr, RawPublicKey, RawPublicKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newSLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPublicKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import raw public key");
            }

            return newSLHDSA_keyPtr;
        }

        public static Byte[] ExportRawPrivateKey(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }

            Byte[] RawPrivateKey = new Byte[GetRawPrivateKeySize(SLHDSA_keyPtr)];
            UInt32 RawPrivateKeyLength = (UInt32)RawPrivateKey.Length;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_ExportPrivate(SLHDSA_keyPtr, RawPrivateKey, ref RawPrivateKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export raw private key");
            }

            return RawPrivateKey;
        }

        public static IntPtr ExportRawPrivateKeyIntPtr(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }

            Boolean IsRawPrivateKeyEmpty = true;
            IntPtr RawPrivateKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsRawPrivateKeyEmpty, GetRawPrivateKeySize(SLHDSA_keyPtr));
            UInt32 RawPrivateKeyLength = (UInt32)GetRawPrivateKeySize(SLHDSA_keyPtr);

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            if (!IsRawPrivateKeyEmpty)
            {
                int result = SLHDSALibrary.wc_SlhDsaKey_ExportPrivate(SLHDSA_keyPtr, RawPrivateKey, ref RawPrivateKeyLength);
                if (result != 0)
                {
                    throw new Exception("Error: Unable to export raw private key");
                }
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPrivateKey);
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);


            if (IsRawPrivateKeyEmpty)
            {
                return IntPtr.Zero;
            }
            else
            {
                return RawPrivateKey;
            }
        }

        public static Byte[] ExportRawPublicKey(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }

            Byte[] RawPublicKey = new Byte[GetRawPublicKeySize(SLHDSA_keyPtr)];
            UInt32 RawPublicKeyLength = (UInt32)RawPublicKey.Length;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            int result = SLHDSALibrary.wc_SlhDsaKey_ExportPublic(SLHDSA_keyPtr, RawPublicKey, ref RawPublicKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export raw public key");
            }

            return RawPublicKey;
        }

        public static IntPtr ExportRawPublicKeyIntPtr(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key ptr must not be null/empty");
            }

            Boolean IsRawPublicKeyEmpty = true;
            IntPtr RawPublicKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsRawPublicKeyEmpty, GetRawPublicKeySize(SLHDSA_keyPtr));
            UInt32 RawPublicKeyLength = (UInt32)GetRawPublicKeySize(SLHDSA_keyPtr);

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            if (!IsRawPublicKeyEmpty)
            {
                int result = SLHDSALibrary.wc_SlhDsaKey_ExportPublic(SLHDSA_keyPtr, RawPublicKey, ref RawPublicKeyLength);
                if (result != 0)
                {
                    throw new Exception("Error: Unable to export raw public key");
                }
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RawPublicKey);
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SLHDSA_keyPtr);


            if (IsRawPublicKeyEmpty)
            {
                return IntPtr.Zero;
            }
            else
            {
                return RawPublicKey;
            }
        }

        public static WSKeyPair MakeKeyPair(IntPtr SLHDSA_keyPtr)
        {
            IntPtr PrivateKey = ExportRawPrivateKeyIntPtr(SLHDSA_keyPtr);
            IntPtr PublicKey = ExportRawPublicKeyIntPtr(SLHDSA_keyPtr);

            return new WSKeyPair(PrivateKey, (int)GetRawPrivateKeySize(SLHDSA_keyPtr), PublicKey, (int)GetRawPublicKeySize(SLHDSA_keyPtr));
        }

        public static WSRevampedKeyPair MakeRevampedKeyPair(IntPtr SLHDSA_keyPtr)
        {
            Byte[] PrivateKey = ExportRawPrivateKey(SLHDSA_keyPtr);
            Byte[] PublicKey = ExportRawPublicKey(SLHDSA_keyPtr);

            return new WSRevampedKeyPair(PublicKey, PrivateKey);
        }

        public static void FreeSLHDSA(IntPtr SLHDSA_keyPtr)
        {
            if (SLHDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: SLHDSA key structure must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(SLHDSA_keyPtr);
            SLHDSALibrary.wc_SlhDsaKey_Free(SLHDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_Free(SLHDSA_keyPtr);
        }
    }
}
