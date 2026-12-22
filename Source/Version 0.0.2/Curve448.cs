using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class Curve448
    {
        //SK = 72 bytes
        //PK = 68 bytes

        public static IntPtr InitCurve448()
        {
            int Curve448StructSize = Curve448Library.wc_curve448GetStructSize();

            Boolean IsEmptyCurve448Obj = true;
            IntPtr Curve448Obj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyCurve448Obj, Curve448StructSize);

            if (!IsEmptyCurve448Obj)
            {
                int result = Curve448Library.wc_curve448InitWithPtr(Curve448Obj);
                if (result != 0)
                {
                    return IntPtr.Zero;
                }
                else
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(Curve448Obj);
                    return Curve448Obj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }

        public static IntPtr ImportFromPrivateKeyDer(IntPtr curve448_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength,Boolean ClearKey=false) 
        {
            if (curve448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPtr must not be null/empty");
            }
            if (PrivateKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Private key must not be null/empty");
            }
            if(PrivateKeyLength != 72) 
            {
                throw new ArgumentException("Error: Private key in der format must be 72 bytes in length");
            }
            IntPtr newcurve448_keyPtr = curve448_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(PrivateKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newcurve448_keyPtr);
            UInt32 idx = 0;
            int result = Curve448Library.wc_Curve448PrivateKeyDecode(
                PrivateKey, ref idx, newcurve448_keyPtr, PrivateKeyLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newcurve448_keyPtr);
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

            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newcurve448_keyPtr);
            return newcurve448_keyPtr;
        }

        public static IntPtr ImportFromPublicKeyDer(IntPtr curve448_keyPtr, IntPtr PublicKey, UInt32 PublicKeyLength)
        {
            if (curve448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPtr must not be null/empty");
            }
            if (PublicKey == IntPtr.Zero)
            {
                throw new ArgumentException("Error: Public key must not be null/empty");
            }
            if (PublicKeyLength != 68)
            {
                throw new ArgumentException("Error: Public key in der format must be 68 bytes in length");
            }

            IntPtr newcurve448_keyPtr = curve448_keyPtr;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(PublicKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newcurve448_keyPtr);

            int result;
            try
            {
                UInt32 idx = 0;
                result = Curve448Library.wc_Curve448PublicKeyDecode(
                    PublicKey, ref idx, newcurve448_keyPtr, PublicKeyLength);
            }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newcurve448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKey);
            }

            if (result != 0)
            {
                throw new Exception("Error: Unable to import public key..");
            }

            return newcurve448_keyPtr;
        }

        public static IntPtr ExportPrivateKeyDerIntPtr(IntPtr curve448_keyPtr)
        {
            if (curve448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPtr must not be null/empty");
            }

            Boolean PrivateKeyDerIsEmpty = true;
            IntPtr PrivateKeyDer = SodiumGuardedHeapAllocation.Sodium_Malloc(ref PrivateKeyDerIsEmpty, 72);

            if (!PrivateKeyDerIsEmpty) 
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
                int result = Curve448Library.wc_Curve448PrivateKeyToDer(curve448_keyPtr, PrivateKeyDer, 72);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr);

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

        public static IntPtr ExportPublicKeyDerIntPtr(IntPtr curve448_keyPtr)
        {
            if (curve448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPtr must not be null/empty");
            }

            Boolean PublicKeyDerIsEmpty = true;
            IntPtr PublicKeyDer = SodiumGuardedHeapAllocation.Sodium_Malloc(ref PublicKeyDerIsEmpty, 68);

            if (!PublicKeyDerIsEmpty)
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
                int result = Curve448Library.wc_Curve448PublicKeyToDer(curve448_keyPtr, PublicKeyDer, 68);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr);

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

        // Raw Curve448 private/public keys are 56 bytes each (big-endian API).
        public static IntPtr ImportRawPrivateKey(IntPtr curve448_keyPtr, Byte[] privateKey, Boolean ClearKey = false)
        {
            if (curve448_keyPtr == IntPtr.Zero) throw new ArgumentException("curve448_keyPtr must not be zero", nameof(curve448_keyPtr));
            if (privateKey == null || privateKey.Length != 56) throw new ArgumentException("Curve448 raw private key must be exactly 56 bytes", nameof(privateKey));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
            int result;
            try { result = Curve448Library.wc_curve448_import_private(privateKey, (uint)privateKey.Length, curve448_keyPtr); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr); }
            if (result != 0) throw new Exception($"wc_curve448_import_private failed: {result}");
            if (ClearKey) SodiumSecureMemory.SecureClearBytes(privateKey);
            return curve448_keyPtr;
        }

        // Caller owns PrivateKey. This overload never frees or clears caller memory.
        public static IntPtr ImportRawPrivateKey(IntPtr curve448_keyPtr, IntPtr privateKey, UInt32 privateKeyLength)
        {
            if (curve448_keyPtr == IntPtr.Zero || privateKey == IntPtr.Zero) throw new ArgumentException("Key and input pointers must not be zero");
            if (privateKeyLength != 56) throw new ArgumentException("Curve448 raw private key must be exactly 56 bytes", nameof(privateKeyLength));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(privateKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
            int result;
            try { result = Curve448Library.wc_curve448_import_private(privateKey, privateKeyLength, curve448_keyPtr); }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(privateKey);
            }
            if (result != 0) throw new Exception($"wc_curve448_import_private failed: {result}");
            return curve448_keyPtr;
        }

        public static IntPtr ImportRawPublicKey(IntPtr curve448_keyPtr, Byte[] publicKey)
        {
            if (curve448_keyPtr == IntPtr.Zero) throw new ArgumentException("curve448_keyPtr must not be zero", nameof(curve448_keyPtr));
            if (publicKey == null || publicKey.Length != 56) throw new ArgumentException("Curve448 raw public key must be exactly 56 bytes", nameof(publicKey));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
            int result;
            try { result = Curve448Library.wc_curve448_import_public(publicKey, (uint)publicKey.Length, curve448_keyPtr); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr); }
            if (result != 0) throw new Exception($"wc_curve448_import_public failed: {result}");
            return curve448_keyPtr;
        }

        // Caller owns PublicKey. This overload never frees or clears caller memory.
        public static IntPtr ImportRawPublicKey(IntPtr curve448_keyPtr, IntPtr publicKey, UInt32 publicKeyLength)
        {
            if (curve448_keyPtr == IntPtr.Zero || publicKey == IntPtr.Zero) throw new ArgumentException("Key and input pointers must not be zero");
            if (publicKeyLength != 56) throw new ArgumentException("Curve448 raw public key must be exactly 56 bytes", nameof(publicKeyLength));
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadOnly(publicKey);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
            int result;
            try { result = Curve448Library.wc_curve448_import_public(publicKey, publicKeyLength, curve448_keyPtr); }
            finally
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(publicKey);
            }
            if (result != 0) throw new Exception($"wc_curve448_import_public failed: {result}");
            return curve448_keyPtr;
        }

        public static Byte[] ExportRawPrivateKey(IntPtr curve448_keyPtr)
        {
            if (curve448_keyPtr == IntPtr.Zero) throw new ArgumentException("curve448_keyPtr must not be zero", nameof(curve448_keyPtr));
            Byte[] output = new Byte[56]; UInt32 length = (uint)output.Length;
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
            int result;
            try { result = Curve448Library.wc_curve448_export_private_raw(curve448_keyPtr, output, ref length); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr); }
            if (result != 0 || length != output.Length) throw new Exception($"wc_curve448_export_private_raw failed: {result}; length={length}");
            return output;
        }

        public static IntPtr ExportRawPrivateKeyIntPtr(IntPtr curve448_keyPtr)
        {
            if (curve448_keyPtr == IntPtr.Zero)
                throw new ArgumentException("curve448_keyPtr must not be zero", nameof(curve448_keyPtr));

            Boolean IsEmpty = true;
            IntPtr PrivateKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmpty, 56);

            if (IsEmpty)
                return IntPtr.Zero;

            UInt32 PrivateKeyLength = 56;

            try
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PrivateKey);

                int result = Curve448Library.wc_curve448_export_private_raw(
                    curve448_keyPtr, PrivateKey, ref PrivateKeyLength);

                if (result != 0 || PrivateKeyLength != 56)
                    throw new Exception($"wc_curve448_export_private_raw failed: {result}; length={PrivateKeyLength}");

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
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr);

                if (PrivateKey != IntPtr.Zero)
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PrivateKey);
            }
        }

        public static Byte[] ExportRawPublicKey(IntPtr curve448_keyPtr)
        {
            if (curve448_keyPtr == IntPtr.Zero) throw new ArgumentException("curve448_keyPtr must not be zero", nameof(curve448_keyPtr));
            Byte[] output = new Byte[56]; UInt32 length = (uint)output.Length;
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
            int result;
            try { result = Curve448Library.wc_curve448_export_public(curve448_keyPtr, output, ref length); }
            finally { SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr); }
            if (result != 0 || length != output.Length) throw new Exception($"wc_curve448_export_public failed: {result}; length={length}");
            return output;
        }

        public static IntPtr ExportRawPublicKeyIntPtr(IntPtr curve448_keyPtr)
        {
            if (curve448_keyPtr == IntPtr.Zero)
                throw new ArgumentException("curve448_keyPtr must not be zero", nameof(curve448_keyPtr));

            Boolean IsEmpty = true;
            IntPtr PublicKey = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmpty, 56);

            if (IsEmpty)
                return IntPtr.Zero;

            UInt32 PublicKeyLength = 56;

            try
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(PublicKey);

                int result = Curve448Library.wc_curve448_export_public(
                    curve448_keyPtr, PublicKey, ref PublicKeyLength);

                if (result != 0 || PublicKeyLength != 56)
                    throw new Exception($"wc_curve448_export_public failed: {result}; length={PublicKeyLength}");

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
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPtr);

                if (PublicKey != IntPtr.Zero)
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(PublicKey);
            }
        }

        public static WSKeyPair MakeKeyPair(IntPtr curve448_keyPtr, Boolean IsRaw=true) 
        {
            if (IsRaw == false) 
            {
                IntPtr PrivateKeyDer;
                IntPtr PublicKeyDer;
                PrivateKeyDer = ExportPrivateKeyDerIntPtr(curve448_keyPtr);
                PublicKeyDer = ExportPublicKeyDerIntPtr(curve448_keyPtr);
                return new WSKeyPair(PrivateKeyDer, 72, PublicKeyDer, 68);
            }
            else 
            {
                IntPtr PrivateKey;
                IntPtr PublicKey;
                PrivateKey = ExportRawPrivateKeyIntPtr(curve448_keyPtr);
                PublicKey = ExportRawPublicKeyIntPtr(curve448_keyPtr);
                return new WSKeyPair(PrivateKey, 56, PublicKey, 56);
            }
        }

        public static WSRevampedKeyPair MakeRevampedKeyPair(IntPtr curve448_keyPtr, Boolean IsRaw = true) 
        {
            Byte[] PrivateKey = ExportRawPrivateKey(curve448_keyPtr);
            Byte[] PublicKey = ExportRawPublicKey(curve448_keyPtr);
            

            return new WSRevampedKeyPair(PublicKey, PrivateKey);
        }

        //set the keysize to 56
        public static IntPtr GenerateCurve448KP(IntPtr curve448_keyPtr, IntPtr rngPtr) 
        {
            if (curve448_keyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPtr must not be null/empty");
            }
            if (rngPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: rngPtr must not be null/empty");
            }
            IntPtr newcurve448_keyPtr = curve448_keyPtr;
            int keySize = 56;
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(newcurve448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(rngPtr);
            int result = Curve448Library.wc_curve448_make_key(rngPtr, keySize, curve448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(newcurve448_keyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(rngPtr);

            if (result != 0) 
            {
                throw new Exception("Error: Unable to generate keypair locally within curve448_key structure");
            }

            return newcurve448_keyPtr;
        }

        public static IntPtr CalculateSharedSecretIntPtr(IntPtr curve448_keyPrivkeyPtr, IntPtr curve448_keyOtherPubkeyPtr) 
        {
            if (curve448_keyPrivkeyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPrivkeyPtr must not be null/empty");
            }
            if (curve448_keyOtherPubkeyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyOtherPubkeyPtr must not be null/empty");
            }

            Boolean IsEmptySharedSecret = true;
            IntPtr SharedSecret = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptySharedSecret, 56);
            UInt32 SharedSecretLength = 56;

            if (!IsEmptySharedSecret) 
            {
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPrivkeyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyOtherPubkeyPtr);
                int result = Curve448Library.wc_curve448_shared_secret(curve448_keyPrivkeyPtr, curve448_keyOtherPubkeyPtr, SharedSecret, ref SharedSecretLength);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPrivkeyPtr);
                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyOtherPubkeyPtr);

                if (result != 0)
                {
                    throw new Exception("Error: Unable to create a shared secret.");
                }

                if (SodiumHelper.Sodium_Is_Zero(SharedSecret, (int)SharedSecretLength) != 1) 
                {
                    throw new Exception("Error: This shared secret is all 0.");
                }

                SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(SharedSecret);
                return SharedSecret;
            }
            else 
            {
                return IntPtr.Zero;
            }
        }

        public static Byte[] CalculateSharedSecret(IntPtr curve448_keyPrivkeyPtr, IntPtr curve448_keyOtherPubkeyPtr) 
        {
            if (curve448_keyPrivkeyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyPrivkeyPtr must not be null/empty");
            }
            if (curve448_keyOtherPubkeyPtr == IntPtr.Zero)
            {
                throw new ArgumentException("Error: curve448_keyOtherPubkeyPtr must not be null/empty");
            }

            Byte[] SharedSecret = new Byte[56];
            UInt32 SharedSecretLength = 56;

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyPrivkeyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(curve448_keyOtherPubkeyPtr);
            int result = Curve448Library.wc_curve448_shared_secret(curve448_keyPrivkeyPtr, curve448_keyOtherPubkeyPtr, SharedSecret, ref SharedSecretLength);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyPrivkeyPtr);
            SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(curve448_keyOtherPubkeyPtr);

            if (result != 0)
            {
                throw new Exception("Error: Unable to create a shared secret.");
            }

            if (SodiumHelper.Sodium_Is_Zero(SharedSecret) != 1)
            {
                throw new Exception("Error: This shared secret is all 0.");
            }

            return SharedSecret;
        }

        public static void FreeCurve448(IntPtr Curve448Obj)
        {
            if (Curve448Obj == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: Curve448 object must not be null/empty");
            }

            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(Curve448Obj);
            Curve448Library.wc_curve448_free(Curve448Obj);
            SodiumGuardedHeapAllocation.Sodium_Free(Curve448Obj);
        }
    }
}
