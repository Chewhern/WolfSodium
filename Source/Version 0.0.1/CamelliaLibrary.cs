using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class CamelliaLibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaGetStructSize();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaInitWithPtr(IntPtr camPtr, Byte[] key, int keyLen, Byte[] iv);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaInitWithPtr(IntPtr camPtr, IntPtr key, int keyLen, Byte[] iv);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaEncryptDirect(IntPtr camPtr, Byte[] OutputBuf, Byte[] InputBuf);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaDecryptDirect(IntPtr camPtr, Byte[] OutputBuf, Byte[] InputBuf);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaCbcEncrypt(IntPtr camPtr, Byte[] OutputBuf, Byte[] InputBuf, UInt32 InputBufSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wc_CamelliaCbcDecrypt(IntPtr camPtr, Byte[] OutputBuf, Byte[] InputBuf, UInt32 InputBufSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void wc_CamelliaFree(IntPtr camPtr);
    }
}
