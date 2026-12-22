using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static partial class WCInitLibrary
    {
        //kindly rename the dll/so into wolfssl for easier usage..
        const string DllName = "wolfssl";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wolfCrypt_Init();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int wolfCrypt_Cleanup();
    }
}
