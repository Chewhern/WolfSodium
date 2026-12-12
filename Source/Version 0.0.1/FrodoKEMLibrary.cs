using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class FrodoKEMLibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemGetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemInitWithPtr(IntPtr Frodo_keyPtr, int type);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_MakeKey(IntPtr Frodo_keyPtr, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_CipherTextSize(IntPtr Frodo_keyPtr, ref UInt32 CipherTextSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_SharedSecretSize(IntPtr Frodo_keyPtr, ref UInt32 SharedSecretSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_Encapsulate(IntPtr Frodo_keyPtr, Byte[] CipherText, Byte[] SharedSecret, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_Encapsulate(IntPtr Frodo_keyPtr, Byte[] CipherText, IntPtr SharedSecret, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_Decapsulate(IntPtr Frodo_keyPtr, Byte[] SharedSecret, Byte[] CipherText, UInt32 CipherTextLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_Decapsulate(IntPtr Frodo_keyPtr, IntPtr SharedSecret, Byte[] CipherText, UInt32 CipherTextLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_DecodePrivateKey(IntPtr Frodo_keyPtr, Byte[] SerializedPrivateKey, UInt32 SerializedPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_DecodePrivateKey(IntPtr Frodo_keyPtr, IntPtr SerializedPrivateKey, UInt32 SerializedPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_DecodePublicKey(IntPtr Frodo_keyPtr, Byte[] SerializedPublicKey, UInt32 SerializedPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_DecodePublicKey(IntPtr Frodo_keyPtr, IntPtr SerializedPublicKey, UInt32 SerializedPublicKeyLength);        

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_PrivateKeySize(IntPtr Frodo_keyPtr, ref UInt32 PrivateKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_PublicKeySize(IntPtr Frodo_keyPtr, ref UInt32 PublicKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_EncodePrivateKey(IntPtr Frodo_keyPtr, Byte[] SerializedPrivateKey, UInt32 SerializedPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_EncodePrivateKey(IntPtr Frodo_keyPtr, IntPtr SerializedPrivateKey, UInt32 SerializedPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_EncodePublicKey(IntPtr Frodo_keyPtr, Byte[] SerializedPublicKey, UInt32 SerializedPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_EncodePublicKey(IntPtr Frodo_keyPtr, IntPtr SerializedPublicKey, UInt32 SerializedPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FrodoKemKey_Free(IntPtr Frodo_keyPtr);
    }
}
