using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class Curve448Library
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448GetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448InitWithPtr(IntPtr curve448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Curve448PrivateKeyDecode(IntPtr PrivateKey, ref UInt32 PrivateKeyStartingIndex, IntPtr curve448_keyPtr, UInt32 PrivateKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Curve448PublicKeyDecode(IntPtr PublicKey, ref UInt32 PublicKeyStartingIndex, IntPtr curve448_keyPtr, UInt32 PublicKeySize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Curve448PrivateKeyToDer(IntPtr curve448_keyPtr, IntPtr PrivateKey, UInt32 PrivateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_Curve448PublicKeyToDer(IntPtr curve448_keyPtr, IntPtr PublicKey, UInt32 PublicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_make_key(IntPtr rngPtr, int keysize, IntPtr curve448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_shared_secret(IntPtr curve448_keyPrivkeyPtr, IntPtr curve448_keyOtherPubkeyPtr, Byte[] SharedSecret, ref UInt32 SharedSecretLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_shared_secret(IntPtr curve448_keyPrivkeyPtr, IntPtr curve448_keyOtherPubkeyPtr, IntPtr SharedSecret, ref UInt32 SharedSecretLength);


        // Raw Curve448 import/export. Raw private/public keys are 56 bytes.
        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_import_private(byte[] privateKey, uint privateKeyLength, IntPtr curve448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_import_private(IntPtr privateKey, uint privateKeyLength, IntPtr curve448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_import_public(byte[] publicKey, uint publicKeyLength, IntPtr curve448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_import_public(IntPtr publicKey, uint publicKeyLength, IntPtr curve448_keyPtr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_export_private_raw(IntPtr curve448_keyPtr, byte[] privateKey, ref uint privateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_export_private_raw(IntPtr curve448_keyPtr, IntPtr privateKey, ref uint privateKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_export_public(IntPtr curve448_keyPtr, byte[] publicKey, ref uint publicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_curve448_export_public(IntPtr curve448_keyPtr, IntPtr publicKey, ref uint publicKeyLength);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void wc_curve448_free(IntPtr curve448_keyPtr);
    }
}
