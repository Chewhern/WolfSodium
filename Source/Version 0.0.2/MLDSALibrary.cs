using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class MLDSALibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaGetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaInitWithPtr(IntPtr MLDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_SetParams(IntPtr MLDSA_keyPtr, Byte Level);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_GetParams(IntPtr MLDSA_keyPtr, ref Byte Level);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_MakeKey(IntPtr MLDSA_keyPtr, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_MakePublicKey(IntPtr MLDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_SignCtx(IntPtr MLDSA_keyPtr, Byte[] Context, Byte ContextLength, Byte[] Signature, ref UInt32 SignatureLength, Byte[] Message, UInt32 MessageLength, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_VerifyCtx(IntPtr MLDSA_keyPtr, Byte[] Signature, UInt32 SignatureLength, Byte[] Context, UInt32 ContextLength, Byte[] Message, UInt32 MessageLength, ref Int32 response);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_Size(IntPtr MLDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_PubSize(IntPtr MLDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_SigSize(IntPtr MLDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_ImportKey(IntPtr MLDSA_keyPtr, Byte[] PrivateKey, UInt32 PrivateKeyLength, Byte[] PublicKey, UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_ImportKey(IntPtr MLDSA_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength, IntPtr PublicKey, UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_ExportKey(IntPtr MLDSA_keyPtr, Byte[] PrivateKey, ref UInt32 PrivateKeyLength, Byte[] PublicKey, ref UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_MlDsaKey_ExportKey(IntPtr MLDSA_keyPtr, IntPtr PrivateKey, ref UInt32 PrivateKeyLength, IntPtr PublicKey, ref UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void wc_MlDsaKey_Free(IntPtr MLDSA_keyPtr);
    }
}
