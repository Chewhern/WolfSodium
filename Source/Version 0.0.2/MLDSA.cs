using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection.Emit;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class MLDSA
    {
        public static readonly Byte WC_ML_DSA_44 = 2;
        public static readonly Byte WC_ML_DSA_65 = 3;
        public static readonly Byte WC_ML_DSA_87 = 5;

        public static IntPtr InitMLDSA()
        {
            int MLDSAStructSize = MLDSALibrary.wc_MlDsaGetStructSize();

            Boolean IsEmptyMLDSAObj = true;
            IntPtr MLDSAObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyMLDSAObj, MLDSAStructSize);

            if (!IsEmptyMLDSAObj)
            {
                int result = MLDSALibrary.wc_MlDsaInitWithPtr(MLDSAObj);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSAObj);
                    return MLDSAObj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static void SetMLDSAParams(IntPtr MLDSA_keyPtr, Byte Level) 
        {
            if(MLDSA_keyPtr == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            if (Level != 2 && Level != 3 && Level != 5) 
            {
                throw new ArgumentException("Error: You did not specify the right MLDSA parameters");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_SetParams(MLDSA_keyPtr,Level);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result != 0) 
            {
                throw new Exception("Error: MLDSA can't set the right parameters");
            }
        }

        public static Byte GetMLDSAParams(IntPtr MLDSA_keyPtr) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }

            Byte Level = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_GetParams(MLDSA_keyPtr, ref Level);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: MLDSA can't set the right parameters");
            }

            return Level;
        }

        public static IntPtr MLDSAMakeKey(IntPtr MLDSA_keyPtr, IntPtr rngPtr) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: RNG pointer must not be null/empty");
            }

            IntPtr newMLDSA_keyPtr = MLDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = MLDSALibrary.wc_MlDsaKey_MakeKey(newMLDSA_keyPtr, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Can't generate key pair for MLDSA");
            }

            return newMLDSA_keyPtr;
        }

        public static void MLDSAGeneratePublicKey(IntPtr MLDSA_keyPtr)
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_MakePublicKey(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: MLDSA can't set the right parameters");
            }
        }

        public static int GetSerializedPrivateKeySize(IntPtr MLDSA_keyPtr) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_Size(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result <= 0) 
            {
                throw new Exception("Error: MLDSA had not been properly initialized and generated..");
            }

            return result;
        }

        public static int GetSerializedPublicKeySize(IntPtr MLDSA_keyPtr)
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_PubSize(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result <= 0)
            {
                throw new Exception("Error: MLDSA had not been properly initialized and generated..");
            }

            return result;
        }

        public static int GetSignatureSize(IntPtr MLDSA_keyPtr)
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_SigSize(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result <= 0)
            {
                throw new Exception("Error: MLDSA had not been properly initialized and generated..");
            }

            return result;
        }

        public static Byte[] SignDetached(IntPtr MLDSA_keyPtr, Byte[] Context, Byte ContextLength, Byte[] Message, UInt32 MessageLength, IntPtr rngPtr) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: RNG pointer must not be null/empty");
            }
            if (Context != null && Context.Length > 255) 
            {
                throw new ArgumentException("Error: Context must not be more than 255 bytes");
            }
            if(Message == null) 
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if(Message.LongLength > UInt32.MaxValue) 
            {
                throw new ArgumentException("Error: Message length must not be greater than " + UInt32.MaxValue + " bytes");
            }

            Byte[] Signature = new Byte[GetSignatureSize(MLDSA_keyPtr)];
            UInt32 SignatureLength = (UInt32)Signature.Length;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = MLDSALibrary.wc_MlDsaKey_SignCtx(MLDSA_keyPtr, Context, ContextLength, Signature, ref SignatureLength, Message, MessageLength, rngPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0 || SignatureLength != (UInt32)Signature.Length) 
            {
                throw new Exception("Error: Unable to sign with MLDSA");
            }

            return Signature;
        }

        public static Byte[] Sign(IntPtr MLDSA_keyPtr, Byte[] Context, Byte ContextLength, Byte[] Message, UInt32 MessageLength, IntPtr rngPtr) 
        {
            Byte[] Signature = SignDetached(MLDSA_keyPtr,Context,ContextLength,Message, MessageLength,rngPtr);

            return Signature.Concat(Message).ToArray();
        }

        public static Boolean VerifyDetached(IntPtr MLDSA_keyPtr, Byte[] Signature, UInt32 SignatureLength, Byte[] Context, UInt32 ContextLength, Byte[] Message, UInt32 MessageLength) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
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
            if (Signature.Length != GetSignatureSize(MLDSA_keyPtr)) 
            {
                throw new ArgumentException("Error: Signature size must be equal to " + GetSignatureSize(MLDSA_keyPtr) + " bytes in length");
            }
            if (Signature.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Signature length must not be greater than " + UInt32.MaxValue + " bytes");
            }

            Int32 response = 0;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_VerifyCtx(MLDSA_keyPtr, Signature, SignatureLength, Context, (UInt32)ContextLength, Message, MessageLength, ref response);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result != 0) return false;
            return response == 1;
        }

        public static Boolean Verify(IntPtr MLDSA_keyPtr, Byte[] SignatureMessage, Byte[] Context, UInt32 ContextLength) 
        {
            if(SignatureMessage == null) 
            {
                throw new ArgumentException("Error: Signature Message must not be null");
            }
            if (SignatureMessage.LongLength <= GetSignatureSize(MLDSA_keyPtr)) 
            {
                throw new ArgumentException("Error: Signature message is invalid");
            }

            Byte[] Signature = new Byte[GetSignatureSize(MLDSA_keyPtr)];
            Byte[] Message = new Byte[SignatureMessage.LongLength - Signature.LongLength];

            Buffer.BlockCopy(SignatureMessage, 0, Signature, 0, Signature.Length);
            Buffer.BlockCopy(SignatureMessage, Signature.Length, Message, 0, Message.Length);

            return VerifyDetached(MLDSA_keyPtr, Signature, (UInt32)Signature.LongLength, Context, (UInt32)ContextLength, Message, (UInt32)Message.LongLength);
        }

        public static IntPtr ImportKeyPair(IntPtr MLDSA_keyPtr, Byte[] PrivateKey, UInt32 PrivateKeyLength, Byte[] PublicKey, UInt32 PublicKeyLength) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            if (PrivateKey == null) 
            {
                throw new ArgumentException("Error: Private key must not be null/empty");
            }
            if (PrivateKey.LongLength != GetSerializedPrivateKeySize(MLDSA_keyPtr)) 
            {
                throw new ArgumentException("Error: Private key must be " + GetSerializedPrivateKeySize(MLDSA_keyPtr) + " bytes in length");
            }
            if (PrivateKey.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Private key must not be greater than "+UInt32.MaxValue+" bytes in length");
            }
            if (PublicKey == null)
            {
                throw new ArgumentException("Error: Public key must not be null/empty");
            }
            if (PublicKey.LongLength != GetSerializedPublicKeySize(MLDSA_keyPtr))
            {
                throw new ArgumentException("Error: Public key must be " + GetSerializedPublicKeySize(MLDSA_keyPtr) + " bytes in length");
            }
            if (PublicKey.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Public key must not be greater than " + UInt32.MaxValue + " bytes in length");
            }

            IntPtr newMLDSA_keyPtr = MLDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLDSA_keyPtr);
            int result;
            try { result = MLDSALibrary.wc_MlDsaKey_ImportKey(newMLDSA_keyPtr, PrivateKey, PrivateKeyLength, PublicKey, PublicKeyLength); }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLDSA_keyPtr);
            }

            if (result != 0) 
            {
                throw new Exception("Error: Unable to import MLDSA key pair");
            }

            return newMLDSA_keyPtr;
        }

        public static IntPtr ImportKeyPair(IntPtr MLDSA_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength, IntPtr PublicKey, UInt32 PublicKeyLength) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }
            if (PrivateKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Private key must not be null/empty");
            }
            if (PrivateKeyLength != GetSerializedPrivateKeySize(MLDSA_keyPtr))
            {
                throw new ArgumentException("Error: Private key must be " + GetSerializedPrivateKeySize(MLDSA_keyPtr) + " bytes in length");
            }
            if (PublicKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Public key must not be null/empty");
            }
            if (PublicKeyLength != GetSerializedPublicKeySize(MLDSA_keyPtr))
            {
                throw new ArgumentException("Error: Public key must be " + GetSerializedPublicKeySize(MLDSA_keyPtr) + " bytes in length");
            }

            IntPtr newMLDSA_keyPtr = MLDSA_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(PrivateKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(PublicKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newMLDSA_keyPtr);
            int result;
            try { result = MLDSALibrary.wc_MlDsaKey_ImportKey(newMLDSA_keyPtr, PrivateKey, PrivateKeyLength, PublicKey, PublicKeyLength); }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newMLDSA_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PrivateKey);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKey);
            }

            if (result != 0)
            {
                throw new Exception("Error: Unable to import MLDSA key pair");
            }

            return newMLDSA_keyPtr;
        }

        public static WSKeyPair MakeKeyPair(IntPtr MLDSA_keyPtr) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }

            UInt32 PrivateKeyLength = 0;
            Boolean IsEmptyPrivateKey = true;
            IntPtr PrivateKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyPrivateKey, PrivateKeyLength);

            UInt32 PublicKeyLength = 0;
            Boolean IsEmptyPublicKey = true;
            IntPtr PublicKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyPublicKey, PublicKeyLength);            

            if(!IsEmptyPrivateKey && !IsEmptyPublicKey) 
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
                int result = MLDSALibrary.wc_MlDsaKey_ExportKey(MLDSA_keyPtr, PrivateKey, ref PrivateKeyLength, PublicKey, ref PublicKeyLength);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

                if (result != 0) 
                {
                    throw new Exception("Error: Unable to export MLDSA key pair");
                }

                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PrivateKey);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKey);
                WSKeyPair MyKeyPair = new WSKeyPair(PrivateKey, (int)PrivateKeyLength, PublicKey, (int)PublicKeyLength);

                return MyKeyPair;
            }
            else 
            {
                return new WSKeyPair();
            }
        }

        public static WSRevampedKeyPair MakeRevampedKeyPair(IntPtr MLDSA_keyPtr) 
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }

            UInt32 PrivateKeyLength = (UInt32)GetSerializedPrivateKeySize(MLDSA_keyPtr);
            Byte[] PrivateKey = new Byte[PrivateKeyLength];

            UInt32 PublicKeyLength = (UInt32)GetSerializedPublicKeySize(MLDSA_keyPtr);
            Byte[] PublicKey = new Byte[PublicKeyLength];

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            int result = MLDSALibrary.wc_MlDsaKey_ExportKey(MLDSA_keyPtr, PrivateKey, ref PrivateKeyLength, PublicKey, ref PublicKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(MLDSA_keyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to export MLDSA key pair");
            }

            WSRevampedKeyPair MyKeyPair;
            if(result == 0) 
            {
                MyKeyPair = new WSRevampedKeyPair(PublicKey, PrivateKey);
            }
            else 
            {
                MyKeyPair = new WSRevampedKeyPair();
            }

            return MyKeyPair;
        }

        public static void FreeMLDSA(IntPtr MLDSA_keyPtr)
        {
            if (MLDSA_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: MLDSA key must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(MLDSA_keyPtr);
            MLDSALibrary.wc_MlDsaKey_Free(MLDSA_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_Free(MLDSA_keyPtr);
        }
    }
}
