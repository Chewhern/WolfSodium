using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class MLKEMLibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemGetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemInitWithPtr(IntPtr MLKEM_keyPtr, int type);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_MakeKey(IntPtr MLKEM_keyPtr, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_CipherTextSize(IntPtr MLKEM_keyPtr, ref UInt32 CipherTextSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_SharedSecretSize(IntPtr MLKEM_keyPtr, ref UInt32 SharedSecretSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_Encapsulate(IntPtr MLKEM_keyPtr, Byte[] CipherText, Byte[] SharedSecret, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_Encapsulate(IntPtr MLKEM_keyPtr, Byte[] CipherText, IntPtr SharedSecret, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_Decapsulate(IntPtr MLKEM_keyPtr, Byte[] SharedSecret, Byte[] CipherText, UInt32 CipherTextLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_Decapsulate(IntPtr MLKEM_keyPtr, IntPtr SharedSecret, Byte[] CipherText, UInt32 CipherTextLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_DecodePrivateKey(IntPtr MLKEM_keyPtr, Byte[] RawPrivateKey, UInt32 RawPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_DecodePrivateKey(IntPtr MLKEM_keyPtr, IntPtr RawPrivateKey, UInt32 RawPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_DecodePublicKey(IntPtr MLKEM_keyPtr, Byte[] RawPublicKey, UInt32 RawPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_DecodePublicKey(IntPtr MLKEM_keyPtr, IntPtr RawPublicKey, UInt32 RawPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_PrivateKeySize(IntPtr MLKEM_keyPtr, ref UInt32 PrivateKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_PublicKeySize(IntPtr MLKEM_keyPtr, ref UInt32 PublicKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_EncodePrivateKey(IntPtr MLKEM_keyPtr, Byte[] RawPrivateKey, UInt32 RawPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_EncodePrivateKey(IntPtr MLKEM_keyPtr, IntPtr RawPrivateKey, UInt32 RawPrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_EncodePublicKey(IntPtr MLKEM_keyPtr, Byte[] RawPublicKey, UInt32 RawPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_EncodePublicKey(IntPtr MLKEM_keyPtr, IntPtr RawPublicKey, UInt32 RawPublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlKemKey_Free(IntPtr MLKEM_keyPtr);
    }
}
