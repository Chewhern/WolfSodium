using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace WolfSodium
{
    public class KEMEncapsulateBox
    {
        public Byte[] CipherText { get; set; }

        public Byte[] SharedSecret { get; set; }

        public IntPtr SharedSecretIntPtr { get; set; }
    }
}
