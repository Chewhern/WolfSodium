using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class RSALibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaGetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaInitWithPtr(IntPtr rsa_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Wolf_GetHashType_SHA256();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int Wolf_GetMgfType_SHA256();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaEncryptSize(IntPtr rsa_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaPrivateKeyDecodeRaw(Byte[] Modulus, UInt32 ModulusSize, Byte[] Exponent, UInt32 ExponentSize, Byte[] D, UInt32 DSize, Byte[] InverseQ, UInt32 InverseQSize, Byte[] P, UInt32 PSize, Byte[] Q, UInt32 QSize, Byte[] DP, UInt32 DPSize, Byte[] DQ, UInt32 DQSize, IntPtr rsa_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaPrivateKeyDecodeRaw(IntPtr Modulus, UInt32 ModulusSize, IntPtr Exponent, UInt32 ExponentSize, IntPtr D, UInt32 DSize, IntPtr InverseQ, UInt32 InverseQSize, IntPtr P, UInt32 PSize, IntPtr Q, UInt32 QSize, IntPtr DP, UInt32 DPSize, IntPtr DQ, UInt32 DQSize, IntPtr rsa_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaPSS_Sign_ex(Byte[] Message, UInt32 MessageLength, Byte[] Signature, UInt32 SignatureLength, int hash_type, int mgf_type, int SaltLength, IntPtr rsa_keyPtr, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_RsaPSS_Verify_ex(Byte[] Signature, UInt32 SignatureLength, Byte[] Message, UInt32 MessageLength, int hash_type, int mgf_type, int SaltLength, IntPtr rsa_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_FreeRsaKey(IntPtr rsa_keyPtr);
    }
}
