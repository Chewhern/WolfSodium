using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public static class WCInit
    {
        public static void Init() 
        {
            int result = WCInitLibrary.wolfCrypt_Init();

            if (result != 0) 
            {
                throw new Exception("Error: Unable to init wolfcrypt");
            }
        }

        public static void CleanUp()
        {
            int result = WCInitLibrary.wolfCrypt_Cleanup();

            if (result != 0)
            {
                throw new Exception("Error: Unable to free resources used by wolfcrypt");
            }
        }
    }
}
