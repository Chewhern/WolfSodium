using ASodium;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Runtime.InteropServices;

namespace WolfSodium
{
    public static class Random
    {
        public static IntPtr InitRandom() 
        {
            int RNGStructSize = RandomLibrary.wc_RngGetStructSize();
            Boolean IsEmptyRNGObj = true;
            IntPtr RNGObj = SodiumGuardedHeapAllocation.Sodium_Malloc(ref IsEmptyRNGObj, RNGStructSize);

            if (!IsEmptyRNGObj)
            {
                int result = RandomLibrary.wc_RngInitWithPtr(RNGObj);
                if (result != 0) 
                {
                    return IntPtr.Zero;
                }
                else 
                {
                    SodiumGuardedHeapAllocation.Sodium_MProtect_NoAccess(RNGObj);
                    return RNGObj;
                }
            }
            else
            {
                return IntPtr.Zero;
            }
        }
		
        public static void FreeRNG(IntPtr RNGObj) 
        {
            if(RNGObj == IntPtr.Zero) 
            {
                throw new ArgumentException("Error: RNG Object must not be null/empty");
            }
            SodiumGuardedHeapAllocation.Sodium_MProtect_ReadWrite(RNGObj);
            int result = RandomLibrary.wc_FreeRng(RNGObj);
            if (result != 0) 
            {
                throw new ArgumentException("Error: This RNG object was not initialized via C#'s custom wrapper..");
            }
            SodiumGuardedHeapAllocation.Sodium_Free(RNGObj);
        }
    }
}
