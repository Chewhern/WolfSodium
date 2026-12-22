using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class ED448
    {
        //Signature size is always 114 bytes
        //PK (DER) = 69 bytes
        //SK (DER) = 73 bytes

        public static IntPtr InitED448()
        {
            int ED448StructSize = ED448Library.wc_ed448GetStructSize();

            Boolean IsEmptyED448Obj = true;
            IntPtr ED448Obj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyED448Obj, ED448StructSize);

            if (!IsEmptyED448Obj)
            {
                int result = ED448Library.wc_ed448InitWithPtr(ED448Obj);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ED448Obj);
                    return ED448Obj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr ImportFromPrivateKeyDer(IntPtr ed448_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength, Boolean ClearKey = false)
        {
            if (ed448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }
            if (PrivateKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Private key must not be null/empty");
            }
            if (PrivateKeyLength != 73)
            {
                throw new ArgumentException("Error: Private key in der format must be 73 bytes in length");
            }

            IntPtr newed448_keyPtr = ed448_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(PrivateKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newed448_keyPtr);
            UInt32 idx = 0;
            int result = ED448Library.wc_Ed448PrivateKeyDecode(
                PrivateKey, ref idx, newed448_keyPtr, PrivateKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newed448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PrivateKey);

            if (result != 0)
            {
                throw new Exception("Error: Unable to import private key..");
            }

            if (ClearKey)
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PrivateKey);
                SodiumGuardedHeapAllocation.Sodium_Free(PrivateKey);
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newed448_keyPtr);
            return newed448_keyPtr;
        }


        public static IntPtr ImportFromPublicKeyDer(IntPtr ed448_keyPtr, IntPtr PublicKey, UInt32 PublicKeyLength)
        {
            if (ed448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }
            if (PublicKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Public key must not be null/empty");
            }
            if (PublicKeyLength != 69)
            {
                throw new ArgumentException("Error: Public key in der format must be 69 bytes in length");
            }

            IntPtr newed448_keyPtr = ed448_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(PublicKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newed448_keyPtr);

            int result;
            try
            {
                UInt32 idx = 0;
                result = ED448Library.wc_Ed448PublicKeyDecode(
                    PublicKey, ref idx, newed448_keyPtr, PublicKeyLength);
            }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newed448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKey);
            }

            if (result != 0)
            {
                throw new Exception("Error: Unable to import public key..");
            }

            return newed448_keyPtr;
        }


        public static IntPtr ExportPrivateKeyDerIntPtr(IntPtr ed448_keyPtr)
        {
            if (ed448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }

            Boolean PrivateKeyDerIsEmpty = true;
            IntPtr PrivateKeyDer = SodiumGuardedHeapAllocation.Sodium_Malloc(ref PrivateKeyDerIsEmpty, 73);

            if (!PrivateKeyDerIsEmpty)
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
                int result = ED448Library.wc_Ed448PrivateKeyToDer(ed448_keyPtr, PrivateKeyDer, 73);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr);

                if (result < 0)
                {
                    throw new Exception("Error: Unable to export private key in der format");
                }

                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PrivateKeyDer);
                return PrivateKeyDer;
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr ExportPublicKeyDerIntPtr(IntPtr ed448_keyPtr)
        {
            if (ed448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }

            Boolean PublicKeyDerIsEmpty = true;
            IntPtr PublicKeyDer = SodiumGuardedHeapAllocation.Sodium_Malloc(ref PublicKeyDerIsEmpty, 69);

            if (!PublicKeyDerIsEmpty)
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
                int result = ED448Library.wc_Ed448PublicKeyToDer(ed448_keyPtr, PublicKeyDer, 69);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr);

                if (result < 0)
                {
                    throw new Exception("Error: Unable to export public key in der format");
                }

                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKeyDer);
                return PublicKeyDer;
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        // Raw Ed448 keys are 57 bytes each. These are distinct from the DER APIs above.
        public static IntPtr ImportRawPrivateKey(IntPtr ed448_keyPtr, Byte[] privateKey, Boolean ClearKey = false)
        {
            if (ed448_keyPtr == IntPtr.Zero) throw new ArgumentException("ed448_keyPtr must not be zero", nameof(ed448_keyPtr));
            if (privateKey == null || privateKey.Length != 57) throw new ArgumentException("Ed448 raw private key must be exactly 57 bytes", nameof(privateKey));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
            int result;
            try { result = ED448Library.wc_ed448_import_private_only(privateKey, (uint)privateKey.Length, ed448_keyPtr); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr); }
            if (result != 0) throw new Exception($"wc_ed448_import_private_only failed: {result}");
            if (ClearKey) SodiumSecureMemory.SecureClearBytes(privateKey);
            return ed448_keyPtr;
        }

        // Caller owns PrivateKey. This overload never frees or clears caller memory.
        public static IntPtr ImportRawPrivateKey(IntPtr ed448_keyPtr, IntPtr privateKey, UInt32 privateKeyLength)
        {
            if (ed448_keyPtr == IntPtr.Zero || privateKey == IntPtr.Zero) throw new ArgumentException("Key and input pointers must not be zero");
            if (privateKeyLength != 57) throw new ArgumentException("Ed448 raw private key must be exactly 57 bytes", nameof(privateKeyLength));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(privateKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
            int result;
            try { result = ED448Library.wc_ed448_import_private_only(privateKey, privateKeyLength, ed448_keyPtr); }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(privateKey);
            }
            if (result != 0) throw new Exception($"wc_ed448_import_private_only failed: {result}");
            return ed448_keyPtr;
        }

        public static IntPtr ImportRawPublicKey(IntPtr ed448_keyPtr, Byte[] publicKey)
        {
            if (ed448_keyPtr == IntPtr.Zero) throw new ArgumentException("ed448_keyPtr must not be zero", nameof(ed448_keyPtr));
            if (publicKey == null || publicKey.Length != 57) throw new ArgumentException("Ed448 raw public key must be exactly 57 bytes", nameof(publicKey));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
            int result;
            try { result = ED448Library.wc_ed448_import_public(publicKey, (uint)publicKey.Length, ed448_keyPtr); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr); }
            if (result != 0) throw new Exception($"wc_ed448_import_public failed: {result}");
            return ed448_keyPtr;
        }

        // Caller owns PublicKey. This overload never frees or clears caller memory.
        public static IntPtr ImportRawPublicKey(IntPtr ed448_keyPtr, IntPtr publicKey, UInt32 publicKeyLength)
        {
            if (ed448_keyPtr == IntPtr.Zero || publicKey == IntPtr.Zero) throw new ArgumentException("Key and input pointers must not be zero");
            if (publicKeyLength != 57) throw new ArgumentException("Ed448 raw public key must be exactly 57 bytes", nameof(publicKeyLength));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(publicKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
            int result;
            try { result = ED448Library.wc_ed448_import_public(publicKey, publicKeyLength, ed448_keyPtr); }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(publicKey);
            }
            if (result != 0) throw new Exception($"wc_ed448_import_public failed: {result}");
            return ed448_keyPtr;
        }

        public static Byte[] ExportRawPrivateKey(IntPtr ed448_keyPtr)
        {
            if (ed448_keyPtr == IntPtr.Zero) throw new ArgumentException("ed448_keyPtr must not be zero", nameof(ed448_keyPtr));
            Byte[] output = new Byte[57]; UInt32 length = (uint)output.Length;
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
            int result;
            try { result = ED448Library.wc_ed448_export_private_only(ed448_keyPtr, output, ref length); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr); }
            if (result != 0 || length != output.Length) throw new Exception($"wc_ed448_export_private_only failed: {result}; length={length}");
            return output;
        }

        public static IntPtr ExportRawPrivateKeyIntPtr(IntPtr ed448_keyPtr)
        {
            if (ed448_keyPtr == IntPtr.Zero)
                throw new ArgumentException("ed448_keyPtr must not be zero", nameof(ed448_keyPtr));

            Boolean IsEmpty = true;
            IntPtr PrivateKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmpty, 57);

            if (IsEmpty)
                return IntPtr.Zero;

            UInt32 PrivateKeyLength = 57;

            try
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PrivateKey);

                int result = ED448Library.wc_ed448_export_private_only(
                    ed448_keyPtr, PrivateKey, ref PrivateKeyLength);

                if (result != 0 || PrivateKeyLength != 57)
                    throw new Exception($"wc_ed448_export_private_only failed: {result}; length={PrivateKeyLength}");

                return PrivateKey;
            }
            catch
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PrivateKey);
                SodiumGuardedHeapAllocation.Sodium_Free(PrivateKey);
                throw;
            }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr);

                if (PrivateKey != IntPtr.Zero)
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PrivateKey);
            }
        }

        public static Byte[] ExportRawPublicKey(IntPtr ed448_keyPtr)
        {
            if (ed448_keyPtr == IntPtr.Zero) throw new ArgumentException("ed448_keyPtr must not be zero", nameof(ed448_keyPtr));
            Byte[] output = new Byte[57]; UInt32 length = (uint)output.Length;
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
            int result;
            try { result = ED448Library.wc_ed448_export_public(ed448_keyPtr, output, ref length); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr); }
            if (result != 0 || length != output.Length) throw new Exception($"wc_ed448_export_public failed: {result}; length={length}");
            return output;
        }

        public static IntPtr ExportRawPublicKeyIntPtr(IntPtr ed448_keyPtr)
        {
            if (ed448_keyPtr == IntPtr.Zero)
                throw new ArgumentException("ed448_keyPtr must not be zero", nameof(ed448_keyPtr));

            Boolean IsEmpty = true;
            IntPtr PublicKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmpty, 57);

            if (IsEmpty)
                return IntPtr.Zero;

            UInt32 PublicKeyLength = 57;

            try
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ed448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PublicKey);

                int result = ED448Library.wc_ed448_export_public(
                    ed448_keyPtr, PublicKey, ref PublicKeyLength);

                if (result != 0 || PublicKeyLength != 57)
                    throw new Exception($"wc_ed448_export_public failed: {result}; length={PublicKeyLength}");

                return PublicKey;
            }
            catch
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PublicKey);
                SodiumGuardedHeapAllocation.Sodium_Free(PublicKey);
                throw;
            }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ed448_keyPtr);

                if (PublicKey != IntPtr.Zero)
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKey);
            }
        }

        public static WSKeyPair MakeKeyPair(IntPtr ed448_keyPtr, Boolean IsRaw = true)
        {
            if (!IsRaw)
            {
                IntPtr PrivateKeyDer = ExportPrivateKeyDerIntPtr(ed448_keyPtr);
                IntPtr PublicKeyDer = ExportPublicKeyDerIntPtr(ed448_keyPtr);

                return new WSKeyPair(PrivateKeyDer, 73, PublicKeyDer, 69);
            }
            else
            {
                IntPtr PrivateKey = ExportRawPrivateKeyIntPtr(ed448_keyPtr);
                IntPtr PublicKey = ExportRawPublicKeyIntPtr(ed448_keyPtr);

                return new WSKeyPair(PrivateKey, 57, PublicKey, 57);
            }
        }

        public static WSRevampedKeyPair MakeRevampedKeyPair(IntPtr ed448_keyPtr)
        {
            Byte[] PrivateKey = ExportRawPrivateKey(ed448_keyPtr);
            Byte[] PublicKey = ExportRawPublicKey(ed448_keyPtr);


            return new WSRevampedKeyPair(PublicKey, PrivateKey);
        }

        // Ed448 private key seed size is 57 bytes.
        public static IntPtr GenerateED448KP(IntPtr ED448_keyPtr, IntPtr rngPtr)
        {
            if (ED448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rngPtr must not be null/empty");
            }
            IntPtr newed448_keyPtr = ED448_keyPtr;
            int keySize = 57;
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newed448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = ED448Library.wc_ed448_make_key(rngPtr, keySize, ED448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newed448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to generate keypair locally within ed448_key structure");
            }

            return newed448_keyPtr;
        }

        //To do..
        public static Byte[] SignMessage(IntPtr ED448_keyPtr, Byte[] Message, Byte[] Context = null) 
        {
            if (ED448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }
            if(Message == null) 
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if (Message.LongLength > UInt32.MaxValue) 
            {
                throw new ArgumentException("Error: Message length must not be more than " + UInt32.MaxValue + " bytes");
            }
            if(Context!=null && Context.Length > 255) 
            {
                throw new ArgumentException("Error: Context length must not be more than 255 bytes");
            }

            Byte ContextLength = 0;
            if (Context != null && Context.Length <= 255)
            {
                ContextLength = (Byte)Context.Length;
            }

            Byte[] Signature = new Byte[114];
            UInt32 SignatureLength = (UInt32)Signature.Length;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ED448_keyPtr);
            int result = ED448Library.wc_ed448_sign_msg(Message, (UInt32)Message.LongLength, Signature, ref SignatureLength, ED448_keyPtr, Context, ContextLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ED448_keyPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to sign the message with ED448");
            }

            return Signature;
        }

        public static Byte[] GenerateSignatureMessage(IntPtr ED448_keyPtr, Byte[] Message, Byte[] Context = null) 
        {
            Byte[] Signature = SignMessage(ED448_keyPtr,Message,Context);

            return Signature.Concat(Message).ToArray();
        }

        public static Boolean VerifySignature(IntPtr ED448_keyPtr, Byte[] Signature, Byte[] Message, Byte[] Context = null) 
        {
            if (ED448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: ed448_keyPtr must not be null/empty");
            }
            if (Message == null)
            {
                throw new ArgumentException("Error: Message must not be null/empty");
            }
            if (Message.LongLength > UInt32.MaxValue)
            {
                throw new ArgumentException("Error: Message length must not be more than " + UInt32.MaxValue + " bytes");
            }
            if (Context != null && Context.Length > 255)
            {
                throw new ArgumentException("Error: Context length must not be more than 255 bytes");
            }
            if (Signature == null) 
            {
                throw new ArgumentException("Error: Signature must not be null/empty");
            }
            if (Signature.Length != 114)
            {
                throw new ArgumentException("Error: Signature must be 114 bytes in length");
            }

            Byte ContextLength = 0;
            if (Context != null && Context.Length <= 255)
            {
                ContextLength = (Byte)Context.Length;
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ED448_keyPtr);
            int verification_result = 0;
            int result = ED448Library.wc_ed448_verify_msg(Signature,(UInt32)Signature.Length,Message,(UInt32)Message.LongLength,ref verification_result, ED448_keyPtr,Context,ContextLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(ED448_keyPtr);

            // wolfSSL reports operation status in result and signature validity in verification_result.
            return result == 0 && verification_result == 1;
        }

        public static Boolean VerifySignatureMessage(IntPtr ED448_keyPtr, Byte[] SignatureMessage, Byte[] Context = null) 
        {
            if (SignatureMessage == null) 
            {
                throw new ArgumentException("Error: SignatureMessage must not be null/empty");
            }
            if (SignatureMessage.Length <= 114) 
            {
                throw new ArgumentException("Error: Invalid signature message");
            }

            Byte[] Signature = new Byte[114];
            Byte[] Message = new Byte[SignatureMessage.Length - Signature.Length];

            Buffer.BlockCopy(SignatureMessage, 0, Signature, 0, Signature.Length);
            Buffer.BlockCopy(SignatureMessage, Signature.Length, Message, 0, Message.Length);

            return VerifySignature(ED448_keyPtr, Signature, Message, Context);
        }

        public static void FreeED448(IntPtr ED448Obj)
        {
            if(ED448Obj == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: ED448 object must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(ED448Obj);
            ED448Library.wc_ed448_free(ED448Obj);
            SodiumGuardedHeapAllocation.Sodium_Free(ED448Obj);
        }
    }
}
