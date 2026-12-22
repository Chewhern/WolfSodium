using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class ED448Library
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448GetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448InitWithPtr(IntPtr ed448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Ed448PrivateKeyDecode(IntPtr PrivateKey, ref UInt32 PrivateKeyStartingIndex, IntPtr ed448_keyPtr, UInt32 PrivateKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Ed448PublicKeyDecode(IntPtr PublicKey, ref UInt32 PublicKeyStartingIndex, IntPtr ed448_keyPtr, UInt32 PublicKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Ed448PrivateKeyToDer(IntPtr ed448_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Ed448PublicKeyToDer(IntPtr ed448_keyPtr, IntPtr PublicKey, UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_make_key(IntPtr rngPtr, int keysize, IntPtr ed448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_sign_msg(Byte[] Message, UInt32 MessageLength, Byte[] Signature, ref UInt32 SignatureLength, IntPtr ed448_keyPtr, Byte[] context, Byte contextLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_verify_msg(Byte[] Signature, UInt32 SignatureLength, Byte[] Message, UInt32 MessageLength, ref int VerificationResult, IntPtr ed448_keyPtr, Byte[] context, Byte contextLength);


        // Raw Ed448 key import/export (57-byte raw private/public keys).
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_import_private_only(byte[] privateKey, uint privateKeyLength, IntPtr ed448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_import_private_only(IntPtr privateKey, uint privateKeyLength, IntPtr ed448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_import_public(byte[] publicKey, uint publicKeyLength, IntPtr ed448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_import_public(IntPtr publicKey, uint publicKeyLength, IntPtr ed448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_export_private_only(IntPtr ed448_keyPtr, byte[] privateKey, ref uint privateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_export_private_only(IntPtr ed448_keyPtr, IntPtr privateKey, ref uint privateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_export_public(IntPtr ed448_keyPtr, byte[] publicKey, ref uint publicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_ed448_export_public(IntPtr ed448_keyPtr, IntPtr publicKey, ref uint publicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void wc_ed448_free(IntPtr ed448_keyPtr);
    }
}
