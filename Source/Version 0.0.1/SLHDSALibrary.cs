using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class SLHDSALibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaGetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaInitWithPtr(IntPtr SLHDSA_keyPtr, int param);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_MakeKey(IntPtr SLHDSA_keyPtr, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_Sign(IntPtr SLHDSA_keyPtr, Byte[] Context, Byte ContextLength, Byte[] Message, UInt32 MessageLength, Byte[] Signature, ref UInt32 SignatureLength, IntPtr rngPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_Verify(IntPtr SLHDSA_keyPtr, Byte[] Context, UInt32 ContextLength, Byte[] Message, UInt32 MessageLength, Byte[] Signature, UInt32 SignatureLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_PrivateSize(IntPtr SLHDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_PublicSize(IntPtr SLHDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_SigSize(IntPtr SLHDSA_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ImportPrivate(IntPtr SLHDSA_keyPtr, Byte[] PrivateKey, UInt32 PrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ImportPrivate(IntPtr SLHDSA_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ImportPublic(IntPtr SLHDSA_keyPtr, Byte[] PublicKey, UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ImportPublic(IntPtr SLHDSA_keyPtr, IntPtr PublicKey, UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ExportPrivate(IntPtr SLHDSA_keyPtr, Byte[] PrivateKey, ref UInt32 PrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ExportPrivate(IntPtr SLHDSA_keyPtr, IntPtr PrivateKey, ref UInt32 PrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ExportPublic(IntPtr SLHDSA_keyPtr, Byte[] PublicKey, ref UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_SlhDsaKey_ExportPublic(IntPtr SLHDSA_keyPtr, IntPtr PublicKey, ref UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void wc_SlhDsaKey_Free(IntPtr SLHDSA_keyPtr);
    }
}
